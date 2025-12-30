/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.sqlinjection.introduction;

import static java.sql.ResultSet.CONCUR_READ_ONLY;
import static java.sql.ResultSet.TYPE_SCROLL_INSENSITIVE;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.sql.PreparedStatement; // SECURITY FIX: Changed from Statement to PreparedStatement
import java.sql.ResultSet;
import java.sql.SQLException;
import org.owasp.webgoat.container.LessonDataSource;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints(
    value = {
      "SqlStringInjectionHint2-1",
      "SqlStringInjectionHint2-2",
      "SqlStringInjectionHint2-3",
      "SqlStringInjectionHint2-4"
    })
public class SqlInjectionLesson2 implements AssignmentEndpoint {

  private final LessonDataSource dataSource;

  public SqlInjectionLesson2(LessonDataSource dataSource) {
    this.dataSource = dataSource;
  }

  @PostMapping("/SqlInjection/attack2")
  @ResponseBody
  public AttackResult completed(@RequestParam String userid) {
    // SECURITY FIX: Changed parameter from 'String query' to 'String userid'
    // Previous implementation accepted full SQL queries, creating SQL injection vulnerability
    // Now accepts only the userid parameter to be used in a parameterized query
    return injectableQuery(userid);
  }

  protected AttackResult injectableQuery(String userid) {
    try (var connection = dataSource.getConnection()) {
      // SECURITY FIX: Replaced Statement.executeQuery(query) with PreparedStatement
      // to prevent SQL injection as recommended by Semgrep rule 'jdbc-sqli'
      //
      // BEFORE (vulnerable): statement.executeQuery(query) - direct user input execution
      // AFTER (secure): PreparedStatement with parameterized query
      PreparedStatement preparedStatement = connection.prepareStatement(
          "SELECT department FROM employees WHERE userid = ?", // Fixed SQL with parameter placeholder
          TYPE_SCROLL_INSENSITIVE, CONCUR_READ_ONLY);
      preparedStatement.setString(1, userid); // Safely bind user input to parameter
      ResultSet results = preparedStatement.executeQuery();
      StringBuilder output = new StringBuilder();

      results.first();

      if (results.getString("department").equals("Marketing")) {
        output.append("<span class='feedback-positive'>SELECT department FROM employees WHERE userid = " + userid + "</span>");
        output.append(SqlInjectionLesson8.generateTable(results));
        return success(this).feedback("sql-injection.2.success").output(output.toString()).build();
      } else {
        return failed(this).feedback("sql-injection.2.failed").output(output.toString()).build();
      }
    } catch (SQLException sqle) {
      return failed(this).feedback("sql-injection.2.failed").output(sqle.getMessage()).build();
    }
  }
}
