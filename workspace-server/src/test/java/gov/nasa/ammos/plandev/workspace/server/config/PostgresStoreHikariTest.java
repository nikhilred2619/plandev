package gov.nasa.ammos.plandev.workspace.server.config;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.Test;
import org.postgresql.Driver;
import org.postgresql.PGProperty;
import org.postgresql.ds.PGSimpleDataSource;
import org.postgresql.jdbc.SslMode;

import java.net.URISyntaxException;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.Optional;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks that the SSL settings survive the production path used by every PlanDev app driver:
 * PostgresStore#sslDataSourceProperties() -> HikariConfig#addDataSourceProperty -> the PGSimpleDataSource that Hikari
 * creates -> the connection properties pgjdbc derives from it. No database is needed.
 */
class PostgresStoreHikariTest {
  private static String fixture(final String name) throws URISyntaxException {
    return Path.of(PostgresStoreHikariTest.class.getResource("/db-ssl/" + name).toURI()).toString();
  }

  /** The connection properties pgjdbc will use for connections from a pool configured like the app drivers. */
  private static Properties connectionProperties(final String sslMode, final String sslRootCert) throws SQLException {
    final var store = new PostgresStore(
        "plandev", "postgres", 5432, "user", "password",
        Optional.ofNullable(sslMode), Optional.ofNullable(sslRootCert));

    // Same configuration as the app drivers.
    final var hikariConfig = new HikariConfig();
    hikariConfig.setDataSourceClassName("org.postgresql.ds.PGSimpleDataSource");
    hikariConfig.addDataSourceProperty("serverName", store.server());
    hikariConfig.addDataSourceProperty("portNumber", store.port());
    hikariConfig.addDataSourceProperty("databaseName", store.database());
    store.sslDataSourceProperties().forEach(hikariConfig::addDataSourceProperty);
    hikariConfig.setUsername(store.user());
    hikariConfig.setPassword(store.password());
    // Test only: create the pool without opening a connection.
    hikariConfig.setInitializationFailTimeout(-1);
    hikariConfig.setMinimumIdle(0);

    // Hikari instantiates PGSimpleDataSource and applies every data source property here; an unknown property name
    // makes this constructor throw.
    try (final var pool = new HikariDataSource(hikariConfig)) {
      final var dataSource = pool.unwrap(PGSimpleDataSource.class);
      // PGSimpleDataSource#getConnection connects through this URL.
      final var properties = Driver.parseURL(dataSource.getUrl(), null);
      assertNotNull(properties, dataSource.getUrl());
      return properties;
    }
  }

  @Test
  void unsetKeepsThePgjdbcDefault() throws SQLException {
    final var properties = connectionProperties(null, null);
    assertNull(PGProperty.SSL_MODE.getOrDefault(properties));
    assertNull(PGProperty.SSL_ROOT_CERT.getOrDefault(properties));
    assertEquals(SslMode.PREFER, SslMode.of(properties));
  }

  @Test
  void disable() throws SQLException {
    assertEquals(SslMode.DISABLE, SslMode.of(connectionProperties("disable", null)));
  }

  @Test
  void requireEncryptsWithoutVerifying() throws SQLException, URISyntaxException {
    final var ca = fixture("ca.pem");
    final var properties = connectionProperties("require", ca);
    assertEquals(SslMode.REQUIRE, SslMode.of(properties));
    assertEquals(ca, PGProperty.SSL_ROOT_CERT.getOrDefault(properties));
    // pgjdbc ignores the root certificate in this mode (see deployment/Environment.md#database-tls).
    assertFalse(SslMode.of(properties).verifyCertificate());
  }

  @Test
  void verifyCaVerifiesTheChainOnly() throws SQLException, URISyntaxException {
    final var ca = fixture("ca.pem");
    final var properties = connectionProperties("verify-ca", ca);
    assertEquals(SslMode.VERIFY_CA, SslMode.of(properties));
    assertEquals(ca, PGProperty.SSL_ROOT_CERT.getOrDefault(properties));
    assertTrue(SslMode.of(properties).verifyCertificate());
    assertFalse(SslMode.of(properties).verifyPeerName());
  }

  @Test
  void verifyFullVerifiesTheChainAndHostName() throws SQLException, URISyntaxException {
    final var bundle = fixture("ca-bundle.pem");
    final var properties = connectionProperties("verify-full", bundle);
    assertEquals(SslMode.VERIFY_FULL, SslMode.of(properties));
    assertEquals(bundle, PGProperty.SSL_ROOT_CERT.getOrDefault(properties));
    assertTrue(SslMode.of(properties).verifyCertificate());
    assertTrue(SslMode.of(properties).verifyPeerName());
  }
}
