const mysql = require("mysql2/promise");

function createDatabasePool(connectionString) {
  if (!connectionString) {
    throw new Error("DATABASE_URL must contain the TiDB connection URL");
  }

  const url = new URL(connectionString);
  if (url.protocol !== "mysql:") {
    throw new Error("DATABASE_URL must use the mysql:// scheme for TiDB");
  }
  if (!url.hostname || !url.username || !url.pathname.replace(/^\//, "")) {
    throw new Error("DATABASE_URL must include a TiDB host, username, and database name");
  }

  const pool = mysql.createPool({
    host: url.hostname,
    port: Number(url.port || 4000),
    user: decodeURIComponent(url.username),
    password: decodeURIComponent(url.password),
    database: decodeURIComponent(url.pathname.replace(/^\//, "")),
    ssl: { minVersion: "TLSv1.2", rejectUnauthorized: true },
    waitForConnections: true,
    connectionLimit: 10,
    dateStrings: true,
  });

  function makeClient(client) {
    return {
      async query(sql, values = []) {
        const orderedValues = [];
        const mysqlSql = sql.replace(/\$(\d+)/g, (_match, index) => {
          const valueIndex = Number(index) - 1;
          if (valueIndex < 0 || valueIndex >= values.length) {
            throw new Error(`Missing value for SQL parameter $${index}`);
          }
          orderedValues.push(values[valueIndex]);
          return "?";
        });
        const [result] = await client.query(mysqlSql, orderedValues);
        if (Array.isArray(result)) {
          return { rows: result, rowCount: result.length };
        }
        return {
          rows: [],
          rowCount: result.affectedRows,
          insertId: result.insertId,
        };
      },
    };
  }

  const queryClient = makeClient(pool);
  return {
    query: queryClient.query,
    async connect() {
      const client = await pool.getConnection();
      const wrappedClient = makeClient(client);
      return {
        query: wrappedClient.query,
        release: () => client.release(),
      };
    },
    end: () => pool.end(),
  };
}

module.exports = { createDatabasePool };
