/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.log4j.jdbc;

import junit.framework.TestCase;

import org.apache.log4j.Appender;
import org.apache.log4j.EnhancedPatternLayout;
import org.apache.log4j.Level;
import org.apache.log4j.LogManager;
import org.apache.log4j.Logger;
import org.apache.log4j.MDC;
import org.apache.log4j.PropertyConfigurator;
import org.apache.log4j.VectorErrorHandler;
import org.apache.log4j.spi.ErrorCode;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.xml.XLevel;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Tests for {@link JDBCAppender}, including SQL injection attempts
 * (CVE-2022-23305) through logged values.
 */
public class JdbcAppenderTest extends TestCase {
  private static final String SECURE_JDBC_REPLACEMENT =
      "org.apache.log4j.jdbc.JDBCAppender.secure_jdbc_replacement";

  private static final String LOCATION = "org.apache.log4j.jdbc.JdbcAppenderTest";

  /**
   * Message that closes the string literal of the message column and appends
   * a second INSERT statement when concatenated into the SQL text.
   */
  private static final String MESSAGE_INJECTION =
      "m'); insert into logs(level,location,message,message2) values('INJECTED','x','y','z";

  /**
   * MDC value that closes the string literal of its column and appends
   * a second INSERT statement when concatenated into the SQL text.
   */
  private static final String MDC_INJECTION =
      "u','v'); insert into logs(level,location,message,message2) values('INJECTED','x','y";

  // Closing the last connection to "in-memory h2" removes the database
  // So we keep the connection during the test
  // The logger opens its own connection
  Connection con;

  public JdbcAppenderTest(final String name) {
    super(name);
  }

  protected void setUp() throws Exception {
    // Explicitly load the H2 driver
    Class.forName("org.h2.Driver");
    con = DriverManager.getConnection("jdbc:h2:mem:test_db");
    Statement st = con.createStatement();
    try {
      st.execute("create table logs(level varchar(100),location varchar(100),message varchar(100),message2 varchar(100))");
    } finally {
      st.close();
    }
  }

  protected void tearDown() throws Exception {
    MDC.remove("user");
    LogManager.shutdown();
    con.close();
  }

  public void testVerifyJdbcInsecure() throws SQLException {
    System.setProperty(SECURE_JDBC_REPLACEMENT, "false");
    try {
      PropertyConfigurator.configure("input/jdbc_h2_bufferSize1.properties");
      Appender jdbcAppender = LogManager.getRootLogger().getAppender("A");
      // Keep errors
      VectorErrorHandler errorHandler = new VectorErrorHandler();
      jdbcAppender.setErrorHandler(errorHandler);

      Logger logger = Logger.getLogger(JdbcAppenderTest.class);

      String oldThreadName = Thread.currentThread().getName();
      try {
        Thread.currentThread().setName("main");
        logger.debug("message with '' quote");
        assertEquals(
            "batchSize=1, so messages should be added immediately",
            "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n",
            joinSorted(getMessages()));

        // It should fail
        logger.fatal("message with ' quote");

        assertEquals(
            "Inserting a message with ' should cause failure in insecure mode, so only one message should be in the DB",
            "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n",
            joinSorted(getMessages()));

        StringBuffer exceptions = new StringBuffer();
        StringBuffer errorCodes = new StringBuffer();
        for (int i = 0; i < errorHandler.size(); i++) {
          Exception ex = errorHandler.getException(i);
          exceptions.append(ex);
          if (ex instanceof SQLException) {
            int code = ((SQLException) ex).getErrorCode();
            // 42000 and 42001 are the H2 "Syntax error in SQL statement" codes
            errorCodes.append(code == 42000 || code == 42001
                ? "SQL syntax error" : ("SQLException.getErrorCode() = " + code));
          } else {
            errorCodes.append("SQL Exception expected, got " + ex.getClass());
          }
          exceptions.append('\n');
          errorCodes.append('\n');
        }
        assertEquals(
            "Logging a message with ' should trigger SQLException 'Syntax error in SQL statement...' when using insecure JDBCAppender mode, actual exceptions are\n" + exceptions,
            "SQL syntax error\n",
            errorCodes.toString());
      } finally {
        Thread.currentThread().setName(oldThreadName);
      }
    } finally {
      System.getProperties().remove(SECURE_JDBC_REPLACEMENT);
    }
  }

  public void testVerifyJdbcBufferSize1() throws SQLException {
    PropertyConfigurator.configure("input/jdbc_h2_bufferSize1.properties");

    Logger logger = Logger.getLogger(JdbcAppenderTest.class);

    String oldThreadName = Thread.currentThread().getName();
    try {
      Thread.currentThread().setName("main");
      logger.debug("message with ' quote");
      assertEquals(
          "batchSize=1, so messages should be added immediately",
          "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n",
          joinSorted(getMessages()));

      logger.fatal("message with \" quote");

      assertEquals(
          "batchSize=1, so two messages should be in DB after two logging calls",
          "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n" +
              "FATAL; org.apache.log4j.jdbc.JdbcAppenderTest; message with \" quote;  org.apache.log4j.jdbc.JdbcAppenderTest FATAL message with \" quote\n",
          joinSorted(getMessages()));
    } finally {
      Thread.currentThread().setName(oldThreadName);
    }
  }

  public void testVerifyJdbcBufferSize2() throws SQLException {
    PropertyConfigurator.configure("input/jdbc_h2_bufferSize2.properties");

    Logger logger = Logger.getLogger(JdbcAppenderTest.class);

    String oldThreadName = Thread.currentThread().getName();
    try {
      Thread.currentThread().setName("main");
      logger.log(XLevel.TRACE, "xtrace message");
      logger.debug("message with ' quote");
      logger.info("message with \" quote");
      logger.warn("?");
      // bufferSize=2, so this messsage won't yet be stored to the db
      logger.error("m4");

      assertEquals(
          "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n" +
              "INFO; org.apache.log4j.jdbc.JdbcAppenderTest; message with \" quote;  org.apache.log4j.jdbc.JdbcAppenderTest INFO message with \" quote\n" +
              "TRACE; org.apache.log4j.jdbc.JdbcAppenderTest; xtrace message;  org.apache.log4j.jdbc.JdbcAppenderTest TRACE xtrace message\n" +
              "WARN; org.apache.log4j.jdbc.JdbcAppenderTest; ?;  org.apache.log4j.jdbc.JdbcAppenderTest WARN ?\n",
          joinSorted(getMessages()));

      logger.fatal("m5");

      assertEquals(
          "Logging m5 message should trigger buffer flush for both m4 and m5",
          "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n" +
              "ERROR; org.apache.log4j.jdbc.JdbcAppenderTest; m4;  org.apache.log4j.jdbc.JdbcAppenderTest ERROR m4\n" +
              "FATAL; org.apache.log4j.jdbc.JdbcAppenderTest; m5;  org.apache.log4j.jdbc.JdbcAppenderTest FATAL m5\n" +
              "INFO; org.apache.log4j.jdbc.JdbcAppenderTest; message with \" quote;  org.apache.log4j.jdbc.JdbcAppenderTest INFO message with \" quote\n" +
              "TRACE; org.apache.log4j.jdbc.JdbcAppenderTest; xtrace message;  org.apache.log4j.jdbc.JdbcAppenderTest TRACE xtrace message\n" +
              "WARN; org.apache.log4j.jdbc.JdbcAppenderTest; ?;  org.apache.log4j.jdbc.JdbcAppenderTest WARN ?\n",
          joinSorted(getMessages()));
    } finally {
      Thread.currentThread().setName(oldThreadName);
    }
  }

  /**
   * Shows that the payload used below is a working SQL injection when the
   * logged values are concatenated into the SQL text, which is what
   * JDBCAppender did before the CVE-2022-23305 fix and still does when the
   * secure replacement is explicitly disabled.
   */
  public void testSqlInjectionPayloadIsExecutedWhenSecureReplacementIsDisabled() throws SQLException {
    System.setProperty(SECURE_JDBC_REPLACEMENT, "false");
    try {
      PropertyConfigurator.configure("input/jdbc_h2_sqlInjection.properties");
      Logger.getLogger(JdbcAppenderTest.class).debug(MESSAGE_INJECTION);

      assertEquals(
          "the logged message injected a second INSERT statement",
          "DEBUG; " + LOCATION + "; ; m\n" +
              "INJECTED; x; y; z\n",
          joinSorted(getMessages()));
    } finally {
      System.getProperties().remove(SECURE_JDBC_REPLACEMENT);
    }
  }

  /**
   * CVE-2022-23305: a logged message (%m) must be stored as data and must not
   * be able to inject SQL statements.
   */
  public void testSqlInjectionThroughMessageIsPrevented() throws SQLException {
    PropertyConfigurator.configure("input/jdbc_h2_sqlInjection.properties");
    Appender jdbcAppender = LogManager.getRootLogger().getAppender("A");
    VectorErrorHandler errorHandler = new VectorErrorHandler();
    jdbcAppender.setErrorHandler(errorHandler);

    Logger.getLogger(JdbcAppenderTest.class).debug(MESSAGE_INJECTION);

    assertEquals(
        "the malicious message must be stored verbatim as a single row",
        "DEBUG; " + LOCATION + "; ; " + MESSAGE_INJECTION + "\n",
        joinSorted(getMessages()));
    assertEquals("no error expected", 0, errorHandler.size());
  }

  /**
   * CVE-2022-23305: values of other conversion patterns, such as the MDC
   * (%X), must be stored as data and must not be able to inject SQL.
   */
  public void testSqlInjectionThroughMDCIsPrevented() throws SQLException {
    PropertyConfigurator.configure("input/jdbc_h2_sqlInjection.properties");
    Appender jdbcAppender = LogManager.getRootLogger().getAppender("A");
    VectorErrorHandler errorHandler = new VectorErrorHandler();
    jdbcAppender.setErrorHandler(errorHandler);

    MDC.put("user", MDC_INJECTION);
    Logger.getLogger(JdbcAppenderTest.class).debug("mdc payload");

    assertEquals(
        "the malicious MDC value must be stored verbatim as a single row",
        "DEBUG; " + LOCATION + "; " + MDC_INJECTION + "; mdc payload\n",
        joinSorted(getMessages()));
    assertEquals("no error expected", 0, errorHandler.size());
  }

  /**
   * Layouts other than PatternLayout cannot be converted to a prepared
   * statement, so they must be rejected rather than formatted into SQL.
   */
  public void testNonPatternLayoutIsRejected() throws SQLException {
    JDBCAppender appender = new JDBCAppender();
    appender.setURL("jdbc:h2:mem:test_db");
    appender.setUser("");
    appender.setPassword("");
    appender.setLayout(new EnhancedPatternLayout(
        "insert into logs(level,location,message,message2) values('%p','%c','%m','%m')"));
    VectorErrorHandler errorHandler = new VectorErrorHandler();
    appender.setErrorHandler(errorHandler);
    try {
      Logger logger = Logger.getLogger(JdbcAppenderTest.class);
      appender.append(new LoggingEvent(Logger.class.getName(), logger, Level.DEBUG,
          MESSAGE_INJECTION, null));
    } finally {
      appender.close();
    }

    assertEquals("one error expected", 1, errorHandler.size());
    assertTrue(errorHandler.getException(0) instanceof IllegalArgumentException);
    assertEquals(ErrorCode.MISSING_LAYOUT, errorHandler.getErrorCode(0));
    assertEquals("nothing should be inserted", "", joinSorted(getMessages()));
  }

  private static String joinSorted(List list) {
    Collections.sort(list);
    StringBuffer sb = new StringBuffer();
    for (int i = 0; i < list.size(); i++) {
      sb.append(list.get(i)).append('\n');
    }
    return sb.toString();
  }

  private List getMessages() throws SQLException {
    List res = new ArrayList();
    PreparedStatement ps = con.prepareStatement("select level,location,message,message2 from logs");
    try {
      ResultSet rs = ps.executeQuery();
      try {
        while (rs.next()) {
          res.add(rs.getString(1) + "; " + rs.getString(2)
              + "; " + rs.getString(3) + "; " + rs.getString(4));
        }
      } finally {
        rs.close();
      }
    } finally {
      ps.close();
    }
    return res;
  }
}
