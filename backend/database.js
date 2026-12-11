const { Pool } = require("pg");

function createDatabasePool(connectionString) {
  if (!connectionString) {
    throw new Error("DATABASE_URL must contain the PostgreSQL connection URL");
  }

  const url = new URL(connectionString);
  if (!["postgres:", "postgresql:"].includes(url.protocol)) {
    throw new Error("DATABASE_URL must use the postgres:// or postgresql:// scheme");
  }
  if (!url.hostname || !url.username || !url.pathname.replace(/^\//, "")) {
    throw new Error("DATABASE_URL must include a PostgreSQL host, username, and database name");
  }

  const pool = new Pool({ connectionString, max: 10 });
  return {
    query: (sql, values) => pool.query(sql, values),
    connect: () => pool.connect(),
    end: () => pool.end(),
  };
}

module.exports = { createDatabasePool };
