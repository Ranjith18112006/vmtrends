const path = require("path");
require("dotenv").config({ path: path.resolve(__dirname, ".env") });
const express = require("express");
const { createDatabasePool } = require("./database");
const crypto = require("crypto");

const bcrypt = require("bcryptjs");

const fs = require("fs");

const FRONTEND_PUBLIC_DIR = path.resolve(__dirname, "..", "frontend", "public");
const EXTERNAL_IMAGES_DIR = path.resolve(__dirname, "..", "..", "images");
const app = express();
app.set("trust proxy", 1);

const FRONTEND_ORIGIN =
  process.env.FRONTEND_URL || `http://localhost:${process.env.FRONTEND_PORT || 5173}`;
app.use((req, res, next) => {
  const origin = req.get("Origin");
  if (origin === FRONTEND_ORIGIN) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Authorization,Content-Type");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

app.use(express.json({ limit: "50mb" }));
app.use("/images", express.static(EXTERNAL_IMAGES_DIR));
app.use("/images", express.static(path.join(FRONTEND_PUBLIC_DIR, "images")));

const pool = createDatabasePool(process.env.DATABASE_URL);
const ADMIN_USER = process.env.ADMIN_USER || "admin";
const ADMIN_PASS = process.env.ADMIN_PASS || "";
const ADMIN_RESET_TOKEN = process.env.ADMIN_RESET_TOKEN || "";
const ADMIN_RESET_TOKEN_HASH = ADMIN_RESET_TOKEN
  ? crypto.createHash("sha256").update(ADMIN_RESET_TOKEN).digest("hex")
  : "";

async function hashPassword(plain) {
  return await bcrypt.hash(plain, 10);
}

async function verifyAndMaybeUpgrade(plainPassword, userRow) {
  if (!userRow || !userRow.password) return false;
  // If user row is already a bcrypt hash ($2a$ or $2b$)
  if (userRow.password.startsWith("$2a$") || userRow.password.startsWith("$2b$")) {
    return await bcrypt.compare(plainPassword, userRow.password);
  }
  // Otherwise check legacy plain-text match and auto-upgrade to bcrypt hash
  if (userRow.password === plainPassword) {
    const hashed = await hashPassword(plainPassword);
    await pool.query("UPDATE users SET password = $1 WHERE id = $2", [hashed, userRow.id]);
    return true;
  }
  return false;
}

async function setupDatabase() {
  const tables = [
    `CREATE TABLE IF NOT EXISTS categories (
      id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
      name VARCHAR(120) NOT NULL UNIQUE
    )`,
    `CREATE TABLE IF NOT EXISTS products (
      id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
      name VARCHAR(255) NOT NULL,
      description TEXT,
      price INT NULL,
      old_price INT NULL,
      image_url VARCHAR(2048),
      tag VARCHAR(120),
      category_id INT,
      size_stock JSON NOT NULL,
      created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT products_category_fk FOREIGN KEY (category_id) REFERENCES categories(id)
    )`,
    `CREATE TABLE IF NOT EXISTS users (
      id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(120) NOT NULL UNIQUE,
      password VARCHAR(255) NOT NULL,
      role VARCHAR(32) NOT NULL DEFAULT 'ADMIN'
    )`,
    `CREATE TABLE IF NOT EXISTS admin_reset_tokens (
      token_hash CHAR(64) NOT NULL PRIMARY KEY,
      used_at DATETIME NULL
    )`,
    `CREATE TABLE IF NOT EXISTS feedback_reports (
      id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
      category VARCHAR(40) NOT NULL,
      description TEXT NOT NULL,
      email VARCHAR(254),
      page_url VARCHAR(2048),
      status VARCHAR(20) NOT NULL DEFAULT 'NEW',
      created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS makeup_services (
      id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
      name VARCHAR(120) NOT NULL UNIQUE,
      description TEXT NOT NULL,
      image_url VARCHAR(2048),
      active TINYINT(1) NOT NULL DEFAULT 1,
      created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS makeup_bookings (
      id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
      service_id INT NULL,
      service_name VARCHAR(120) NOT NULL,
      customer_name VARCHAR(120) NOT NULL,
      phone VARCHAR(40) NOT NULL,
      event_type VARCHAR(120) NOT NULL,
      event_date DATE NOT NULL,
      event_time VARCHAR(10) NOT NULL,
      venue VARCHAR(500) NOT NULL,
      notes TEXT NOT NULL,
      status VARCHAR(32) NOT NULL DEFAULT 'Pending',
      created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT makeup_bookings_service_fk FOREIGN KEY (service_id) REFERENCES makeup_services(id) ON DELETE SET NULL
    )`,
    `CREATE TABLE IF NOT EXISTS makeup_portfolio (
      id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
      title VARCHAR(160) NOT NULL,
      function_type VARCHAR(120) NOT NULL,
      event_date DATE NULL,
      details TEXT NOT NULL,
      media_url VARCHAR(2048) NOT NULL,
      media_type VARCHAR(16) NOT NULL,
      media_items JSON NOT NULL,
      active TINYINT(1) NOT NULL DEFAULT 1,
      created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS makeup_portfolio_comments (
      id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
      portfolio_id INT NOT NULL,
      customer_name VARCHAR(80) NOT NULL,
      comment TEXT NOT NULL,
      is_public TINYINT(1) NOT NULL DEFAULT 1,
      created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT makeup_portfolio_comments_fk FOREIGN KEY (portfolio_id) REFERENCES makeup_portfolio(id) ON DELETE CASCADE
    )`,
    `CREATE TABLE IF NOT EXISTS makeup_gallery_requests (
      id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
      customer_name VARCHAR(120) NOT NULL,
      phone VARCHAR(16) NOT NULL,
      status VARCHAR(16) NOT NULL DEFAULT 'PENDING',
      access_pin_hash VARCHAR(255),
      created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      INDEX makeup_gallery_requests_status_created (status, created_at)
    )`,
    `CREATE TABLE IF NOT EXISTS makeup_gallery_sessions (
      token_hash CHAR(64) NOT NULL PRIMARY KEY,
      request_id INT NOT NULL,
      expires_at DATETIME NOT NULL,
      created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT makeup_gallery_sessions_request_fk FOREIGN KEY (request_id) REFERENCES makeup_gallery_requests(id) ON DELETE CASCADE,
      INDEX makeup_gallery_sessions_expiry (expires_at)
    )`,
  ];
  for (const table of tables) await pool.query(table);
  await migrateLegacyPortfolioMedia();

  if (ADMIN_RESET_TOKEN) {
    if (!/^[a-f0-9]{64}$/i.test(ADMIN_RESET_TOKEN)) {
      throw new Error("ADMIN_RESET_TOKEN must be 64 hexadecimal characters");
    }
    await pool.query(
      "INSERT IGNORE INTO admin_reset_tokens (token_hash, used_at) VALUES ($1, NULL)",
      [ADMIN_RESET_TOKEN_HASH]
    );
  }

  const { rows: commentColumns } = await pool.query("SHOW COLUMNS FROM makeup_portfolio_comments");
  if (!commentColumns.some(column => column.Field === "is_public")) {
    await pool.query("ALTER TABLE makeup_portfolio_comments ADD COLUMN is_public TINYINT(1) NOT NULL DEFAULT 1");
  }

  const { rows: serviceColumns } = await pool.query("SHOW COLUMNS FROM makeup_services");
  const serviceColumnNames = new Set(serviceColumns.map(column => column.Field));
  if (!serviceColumnNames.has("name")) {
    if (!serviceColumnNames.has("service_name")) {
      throw new Error("Existing makeup_services table has no name or service_name column");
    }
    await pool.query("ALTER TABLE makeup_services ADD COLUMN name VARCHAR(120) NULL");
    await pool.query("UPDATE makeup_services SET name = service_name WHERE name IS NULL");
  }
  if (!serviceColumnNames.has("image_url")) {
    await pool.query("ALTER TABLE makeup_services ADD COLUMN image_url VARCHAR(2048) NULL");
    if (serviceColumnNames.has("image")) {
      await pool.query("UPDATE makeup_services SET image_url = image WHERE image_url IS NULL");
    }
  }
  if (!serviceColumnNames.has("active")) {
    await pool.query("ALTER TABLE makeup_services ADD COLUMN active TINYINT(1) NOT NULL DEFAULT 1");
    if (serviceColumnNames.has("status")) {
      await pool.query(
        "UPDATE makeup_services SET active = LOWER(status) IN ('active', 'true', '1')"
      );
    }
  }
  if (!serviceColumnNames.has("created_at")) {
    await pool.query(
      "ALTER TABLE makeup_services ADD COLUMN created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"
    );
  }

  const { rows: duplicateServices } = await pool.query(`
    SELECT name FROM makeup_services
    GROUP BY name HAVING COUNT(*) > 1 LIMIT 1
  `);
  if (duplicateServices.length) {
    throw new Error(`Duplicate makeup service name prevents migration: ${duplicateServices[0].name}`);
  }
  const { rows: serviceIndexes } = await pool.query("SHOW INDEX FROM makeup_services");
  const nameHasUniqueIndex = serviceIndexes.some(index =>
    index.Column_name === "name" && Number(index.Non_unique) === 0
  );
  if (!nameHasUniqueIndex) {
    await pool.query("ALTER TABLE makeup_services MODIFY name VARCHAR(120) NOT NULL");
    await pool.query("ALTER TABLE makeup_services ADD UNIQUE INDEX makeup_services_name_unique (name)");
  }

  await pool.query(`
    INSERT IGNORE INTO makeup_services (name, description) VALUES
      ('Bridal Makeup', 'Wedding-day makeup and bridal styling, tailored to your look.'),
      ('Hairstyle', 'Event hairstyles for brides, family, and guests.'),
      ('Saree Draping', 'Professional saree draping for weddings and special occasions.'),
      ('Flower Making', 'Traditional floral hair adornments and flower styling.')
  `);

  const { rows: categoryRows } = await pool.query("SELECT COUNT(*) AS n FROM categories");
  if (Number(categoryRows[0].n) === 0) {
    for (const name of ["Sarees", "Kurtis", "Western", "Kids"]) {
      await pool.query("INSERT IGNORE INTO categories (name) VALUES ($1)", [name]);
    }

    const { rows: categories } = await pool.query("SELECT id, name FROM categories");
    const categoryIds = new Map(categories.map(category => [category.name, category.id]));
    const sample = [
      ["Kanjivaram Silk Saree", 6499, 7999, "New", "Sarees", { "Free size": 5 }, "/images/WhatsApp Image 2026-11-08 at 19.55.46.jpeg"],
      ["Cotton Printed Saree", 1299, null, null, "Sarees", { "Free size": 12 }, "/images/WhatsApp Image 2026-11-08 at 19.58.43.jpeg"],
      ["Embroidered Anarkali Kurti", 1599, 1999, "Sale", "Kurtis", { S: 4, M: 6, L: 5, XL: 2 }, "/images/WhatsApp Image 2026-11-08 at 19.59.04.jpeg"],
      ["Straight Cut Daily Kurti", 799, null, null, "Kurtis", { S: 8, M: 10, L: 7 }, "/images/WhatsApp Image 2026-11-08 at 19.55.43.jpeg"],
      ["Floral Midi Dress", 1799, null, "New", "Western", { S: 3, M: 4, L: 2 }, "/images/WhatsApp Image 2026-11-08 at 19.58.55.jpeg"],
      ["Party Frock", 999, null, null, "Kids", { "2-3 yr": 4, "4-5 yr": 5 }, "/images/WhatsApp Image 2026-11-08 at 19.56.27.jpeg"],
    ];

    for (const [name, price, oldPrice, tag, category, stock, imageUrl] of sample) {
      await pool.query(
        "INSERT INTO products (name, price, old_price, tag, category_id, size_stock, image_url) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        [name, price, oldPrice, tag, categoryIds.get(category), JSON.stringify(stock), imageUrl]
      );
    }
  }
  await pool.query("INSERT IGNORE INTO categories (name) VALUES ('New Arrivals')");

  const imageUpdates = [
    ["%anarkali%", "/images/WhatsApp Image 2026-11-08 at 19.59.04.jpeg"],
    ["%daily kurti%", "/images/WhatsApp Image 2026-11-08 at 19.55.43.jpeg"],
    ["%floral midi%", "/images/WhatsApp Image 2026-11-08 at 19.58.55.jpeg"],
    ["%saree%", "/images/WhatsApp Image 2026-11-08 at 19.55.46.jpeg"],
  ];
  for (const [pattern, imageUrl] of imageUpdates) {
    await pool.query(
      "UPDATE products SET image_url = $1 WHERE LOWER(name) LIKE $2 AND (image_url IS NULL OR image_url = '')",
      [imageUrl, pattern]
    );
  }

  const { rows: adminRows } = await pool.query("SELECT COUNT(*) AS n FROM users WHERE role = 'ADMIN'");
  if (Number(adminRows[0].n) === 0 && ADMIN_USER && ADMIN_PASS) {
    const hashed = await hashPassword(ADMIN_PASS);
    await pool.query(
      "INSERT INTO users (username, password, role) VALUES ($1, $2, 'ADMIN')",
      [ADMIN_USER, hashed]
    );
  }
}

const SELECT_PRODUCTS = `
  SELECT p.*, c.name AS category_name
  FROM products p
  LEFT JOIN categories c ON c.id = p.category_id
`;

function toProduct(r, includePricing = false) {
  const product = {
    id: r.id,
    name: r.name,
    description: r.description,
    imageUrl: r.image_url,
    tag: r.tag,
    category: r.category_id ? { id: r.category_id, name: r.category_name } : null,
    sizeStock: r.size_stock || {},
    createdAt: r.created_at || null,
  };
  if (includePricing) {
    product.price = r.price;
    product.oldPrice = r.old_price;
  }
  return product;
}

function getStockTotal(sizeStock) {
  return Object.values(sizeStock || {}).reduce((total, value) => {
    const quantity = Number(value);
    if (!Number.isInteger(quantity)) throw new Error("Product stock values must be integers");
    return total + quantity;
  }, 0);
}

function normalizeImageUrl(url) {
  try {
    return decodeURIComponent(url);
  } catch {
    return url;
  }
}

function readProduct(b) {
  const name = (b.name || "").trim();
  const price = b.price == null || b.price === "" ? null : Number(b.price);
  const categoryId = b.category && Number(b.category.id);

  if (!name) return { error: "Name is required" };
  if (price !== null && (!Number.isInteger(price) || price <= 0)) {
    return { error: "Price must be a whole number above 0, or leave it empty" };
  }
  if (!categoryId) return { error: "Please choose a category" };

  const sizeStock = b.sizeStock && typeof b.sizeStock === "object" ? b.sizeStock : {};

  return {
    value: [
      name,
      b.description || null,
      price,
      b.oldPrice ? Number(b.oldPrice) : null,
      b.imageUrl || null,
      b.tag || null,
      categoryId,
      JSON.stringify(sizeStock),
    ],
  };
}

function getLocalImages() {
  const imageDirs = [
    path.join(FRONTEND_PUBLIC_DIR, "images"),
    EXTERNAL_IMAGES_DIR,
  ];
  const imagesByName = new Map();
  for (const imageDir of imageDirs) {
    if (!fs.existsSync(imageDir)) continue;
    for (const filename of fs.readdirSync(imageDir).filter(file =>
      /\.(jpe?g|png|webp|avif)$/i.test(file) && file.toLowerCase() !== "makeup.png"
    )) {
      if (!imagesByName.has(filename)) {
        imagesByName.set(filename, {
          filename,
          url: `/images/${encodeURIComponent(filename)}`,
        });
      }
    }
  }
  return [...imagesByName.values()].sort((a, b) => a.filename.localeCompare(b.filename));
}

const route = (fn) => async (req, res) => {
  try {
    await fn(req, res);
  } catch (err) {
    if (err.code === "ER_DUP_ENTRY") return res.status(409).json({ message: "This already exists" });
    if (err.code === "ER_NO_REFERENCED_ROW_2" || err.code === "ER_ROW_IS_REFERENCED_2") {
      return res.status(409).json({ message: "Remove the dresses in this category first" });
    }
    console.error(err);
    res.status(500).json({ message: "Server error. Please try again." });
  }
};

const feedbackRateLimits = new Map();
const FEEDBACK_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const FEEDBACK_RATE_LIMIT_MAX = 5;

function isFeedbackRateLimited(ip) {
  const now = Date.now();
  for (const [key, entry] of feedbackRateLimits) {
    if (entry.resetAt <= now) feedbackRateLimits.delete(key);
  }

  const entry = feedbackRateLimits.get(ip);
  if (!entry || entry.resetAt <= now) {
    feedbackRateLimits.set(ip, { count: 1, resetAt: now + FEEDBACK_RATE_LIMIT_WINDOW_MS });
    return false;
  }
  if (entry.count >= FEEDBACK_RATE_LIMIT_MAX) return true;
  entry.count += 1;
  return false;
}

app.post("/api/feedback", route(async (req, res) => {
  if (String(req.body?.website || "").trim()) {
    return res.status(201).json({ message: "Thanks, your report was received." });
  }
  if (isFeedbackRateLimited(req.ip || req.socket.remoteAddress || "unknown")) {
    return res.status(429).json({ message: "Too many reports. Please try again later." });
  }

  const category = String(req.body?.category || "").trim();
  const description = String(req.body?.description || "").trim();
  const email = String(req.body?.email || "").trim();
  const pageUrl = String(req.body?.pageUrl || "").trim();
  const allowedCategories = ["Website bug", "Product or stock", "Booking", "Other"];

  if (!allowedCategories.includes(category)) {
    return res.status(400).json({ message: "Choose a report category." });
  }
  if (description.length < 10 || description.length > 2000) {
    return res.status(400).json({ message: "Describe the issue in 10 to 2000 characters." });
  }
  if (email.length > 254 || (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))) {
    return res.status(400).json({ message: "Enter a valid email address or leave it empty." });
  }
  if (pageUrl.length > 2048) {
    return res.status(400).json({ message: "Page address is too long." });
  }

  const result = await pool.query(
    "INSERT INTO feedback_reports (category, description, email, page_url) VALUES ($1, $2, $3, $4)",
    [category, description, email || null, pageUrl || null]
  );
  res.status(201).json({ id: result.insertId, message: "Thanks, your report was received." });
}));

async function getAuthenticatedAdmin(req) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Basic ")) return null;

  const decoded = Buffer.from(header.replace("Basic ", ""), "base64").toString();
  const separator = decoded.indexOf(":");
  if (separator === -1) return null;

  const username = decoded.slice(0, separator);
  const password = decoded.slice(separator + 1);

  const { rows } = await pool.query(
    "SELECT id, username, password FROM users WHERE username = $1 AND role = 'ADMIN'",
    [username]
  );

  if (!rows.length) return null;
  const valid = await verifyAndMaybeUpgrade(password, rows[0]);
  if (!valid) return null;

  return { id: rows[0].id, username: rows[0].username };
}

async function needLogin(req, res, next) {
  try {
    const admin = await getAuthenticatedAdmin(req);
    if (admin) {
      req.admin = admin;
      return next();
    }

    res.set("WWW-Authenticate", 'Basic realm="VMTrends Admin"');
    res.status(401).json({ message: "Admin login required" });
  } catch (err) {
    console.error("Admin authentication failed:", err);
    res.status(503).json({ message: "Admin authentication is temporarily unavailable. Please try again." });
  }
}

async function needGalleryAccess(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : "";
    if (!/^[a-f0-9]{64}$/i.test(token)) {
      return res.status(401).json({ message: "Register and enter your gallery PIN to view previous work" });
    }

    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    const { rows } = await pool.query(`
      SELECT s.request_id AS requestId
      FROM makeup_gallery_sessions s
      JOIN makeup_gallery_requests r ON r.id = s.request_id
      WHERE s.token_hash = $1 AND s.expires_at > CURRENT_TIMESTAMP AND r.status = 'APPROVED'
      LIMIT 1
    `, [tokenHash]);
    if (!rows.length) {
      return res.status(401).json({ message: "Your gallery access has expired. Enter your PIN again." });
    }
    res.set("Cache-Control", "private, no-store, max-age=0");
    req.galleryRequestId = rows[0].requestId;
    req.galleryTokenHash = tokenHash;
    next();
  } catch (error) {
    console.error("Gallery access authentication failed:", error);
    res.status(503).json({ message: "Gallery access is temporarily unavailable. Please try again." });
  }
}

app.get("/api/makeup/services", route(async (req, res) => {
  const { rows } = await pool.query(
    "SELECT id, name, description, image_url AS imageUrl FROM makeup_services WHERE active = TRUE ORDER BY id"
  );
  res.json(rows);
}));

app.get("/api/admin/makeup/services", needLogin, route(async (req, res) => {
  const { rows } = await pool.query(
    "SELECT id, name, description, image_url AS imageUrl, active FROM makeup_services ORDER BY id"
  );
  res.json(rows);
}));

const LEGACY_PORTFOLIO_MEDIA_DIR = path.join(FRONTEND_PUBLIC_DIR, "uploads", "makeup");
const PORTFOLIO_MEDIA_DIR = path.resolve(
  process.env.PORTFOLIO_MEDIA_DIR || path.join(__dirname, "private_uploads", "makeup")
);
const PORTFOLIO_MEDIA_TYPES = {
  "image/jpeg": "jpg",
  "image/png": "png",
  "image/webp": "webp",
  "video/mp4": "mp4",
  "video/webm": "webm",
  "video/quicktime": "mov",
};
const MAX_PORTFOLIO_MEDIA_BYTES = 25 * 1024 * 1024;
const PORTFOLIO_MEDIA_PATH_PATTERN = /^\/uploads\/makeup\/[a-f0-9-]+\.(?:jpg|png|webp|mp4|webm|mov)$/i;
const galleryRateLimits = new Map();

async function migrateLegacyPortfolioMedia() {
  await fs.promises.mkdir(PORTFOLIO_MEDIA_DIR, { recursive: true });
  let filenames;
  try {
    filenames = await fs.promises.readdir(LEGACY_PORTFOLIO_MEDIA_DIR);
  } catch (error) {
    if (error.code === "ENOENT") return;
    throw error;
  }

  for (const filename of filenames) {
    if (!/^[a-f0-9-]+\.(?:jpg|png|webp|mp4|webm|mov)$/i.test(filename)) continue;
    const source = path.join(LEGACY_PORTFOLIO_MEDIA_DIR, filename);
    const destination = path.join(PORTFOLIO_MEDIA_DIR, filename);
    try {
      await fs.promises.access(destination);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      await fs.promises.copyFile(source, destination, fs.constants.COPYFILE_EXCL);
    }
    await fs.promises.unlink(source);
  }
}

function normalizeGalleryPhone(value) {
  const phone = String(value || "").trim().replace(/[\s().-]/g, "");
  if (!/^\+?\d{10,15}$/.test(phone)) return null;
  return phone.replace(/^\+/, "");
}

function isGalleryRateLimited(key, limit, windowMs) {
  const now = Date.now();
  if (galleryRateLimits.size > 5000) {
    for (const [storedKey, entry] of galleryRateLimits) {
      if (now - entry.startedAt >= entry.windowMs * 2) galleryRateLimits.delete(storedKey);
    }
  }
  const current = galleryRateLimits.get(key);
  if (!current || now - current.startedAt >= windowMs) {
    galleryRateLimits.set(key, { startedAt: now, count: 1, windowMs });
    return false;
  }
  current.count += 1;
  return current.count > limit;
}

function readStoredMediaItems(value) {
  if (Array.isArray(value)) return value;
  if (typeof value !== "string") return [];
  try {
    const parsed = JSON.parse(value);
    if (!Array.isArray(parsed)) throw new Error("Expected an array");
    return parsed;
  } catch (error) {
    throw new Error("Stored makeup portfolio media is invalid", { cause: error });
  }
}

function portfolioMediaPath(mediaUrl) {
  if (!PORTFOLIO_MEDIA_PATH_PATTERN.test(mediaUrl || "")) return null;
  const filePath = path.resolve(PORTFOLIO_MEDIA_DIR, path.basename(mediaUrl));
  const mediaRoot = path.resolve(PORTFOLIO_MEDIA_DIR) + path.sep;
  return filePath.startsWith(mediaRoot) ? filePath : null;
}

async function servePortfolioMedia(req, res, isAdmin) {
  const portfolioId = Number(req.params.id);
  const mediaIndex = Number(req.params.index);
  if (!Number.isSafeInteger(portfolioId) || portfolioId <= 0 ||
      !Number.isSafeInteger(mediaIndex) || mediaIndex < 0) {
    return res.status(404).end();
  }

  const { rows } = await pool.query(
    "SELECT media_url AS mediaUrl, media_type AS mediaType, media_items AS mediaItems, active FROM makeup_portfolio WHERE id = $1",
    [portfolioId]
  );
  if (!rows.length || (!isAdmin && !rows[0].active)) return res.status(404).end();

  const mediaItems = readStoredMediaItems(rows[0].mediaItems);
  if (!mediaItems.length && rows[0].mediaUrl && rows[0].mediaType) {
    mediaItems.push({ url: rows[0].mediaUrl, type: rows[0].mediaType });
  }
  const media = mediaItems[mediaIndex];
  const filePath = portfolioMediaPath(media?.url);
  if (!filePath) return res.status(404).end();
  try {
    await fs.promises.access(filePath, fs.constants.R_OK);
  } catch (error) {
    if (error.code === "ENOENT") return res.status(404).end();
    throw error;
  }

  res.set({
    "Cache-Control": "private, no-store, max-age=0",
    "Content-Disposition": "inline; filename=\"previous-work-media\"",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  });
  res.type(path.extname(filePath));
  res.sendFile(filePath, error => {
    if (!error || res.headersSent) return;
    if (error.code === "ENOENT") return res.status(404).end();
    console.error("Could not serve private makeup portfolio media:", error);
    res.status(500).end();
  });
}

app.post("/api/makeup/gallery/requests", route(async (req, res) => {
  const ip = req.ip || req.socket.remoteAddress || "unknown";
  if (isGalleryRateLimited(`request:${ip}`, 5, 60 * 60 * 1000)) {
    return res.status(429).json({ message: "Too many requests. Please try again later." });
  }
  const name = String(req.body?.name || "").trim();
  const phone = normalizeGalleryPhone(req.body?.phone);
  if (!name || name.length > 120 || !phone) {
    return res.status(400).json({ message: "Enter your name and a valid phone number" });
  }

  const { rows: pending } = await pool.query(
    "SELECT id FROM makeup_gallery_requests WHERE phone = $1 AND status = 'PENDING' LIMIT 1",
    [phone]
  );
  if (pending.length) {
    return res.status(409).json({ message: "Your request is already waiting for an admin call" });
  }
  const { rows: approved } = await pool.query(
    "SELECT id FROM makeup_gallery_requests WHERE phone = $1 AND status = 'APPROVED' LIMIT 1",
    [phone]
  );
  if (approved.length) {
    return res.status(409).json({ message: "This number is approved already. Enter the PIN shared by the admin." });
  }

  await pool.query(
    "INSERT INTO makeup_gallery_requests (customer_name, phone) VALUES ($1, $2)",
    [name, phone]
  );
  res.status(201).json({ message: "Request received. Our admin will call to verify your previous makeup registration." });
}));

app.post("/api/makeup/gallery/access", route(async (req, res) => {
  const phone = normalizeGalleryPhone(req.body?.phone);
  const pin = String(req.body?.pin || "").trim();
  const ip = req.ip || req.socket.remoteAddress || "unknown";
  if (!phone || !/^\d{8}$/.test(pin)) {
    return res.status(400).json({ message: "Enter your registered phone number and 8-digit PIN" });
  }
  if (isGalleryRateLimited(`access:${ip}:${phone}`, 8, 15 * 60 * 1000)) {
    return res.status(429).json({ message: "Too many attempts. Please wait 15 minutes before trying again." });
  }

  const { rows } = await pool.query(
    "SELECT id, customer_name AS customerName, phone, access_pin_hash AS accessPinHash FROM makeup_gallery_requests WHERE phone = $1 AND status = 'APPROVED' ORDER BY updated_at DESC LIMIT 1",
    [phone]
  );
  if (!rows.length || !rows[0].accessPinHash || !await bcrypt.compare(pin, rows[0].accessPinHash)) {
    return res.status(401).json({ message: "Phone number or PIN is incorrect, or access has not been approved" });
  }

  const token = crypto.randomBytes(32).toString("hex");
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  await pool.query(
    "DELETE FROM makeup_gallery_sessions WHERE expires_at <= CURRENT_TIMESTAMP"
  );
  await pool.query(
    "INSERT INTO makeup_gallery_sessions (token_hash, request_id, expires_at) VALUES ($1, $2, DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 12 HOUR))",
    [tokenHash, rows[0].id]
  );
  res.set("Cache-Control", "no-store").json({
    token,
    watermark: `Private viewing · ${rows[0].customerName} · ••••${rows[0].phone.slice(-4)}`,
  });
}));

app.delete("/api/makeup/gallery/session", needGalleryAccess, route(async (req, res) => {
  await pool.query(
    "DELETE FROM makeup_gallery_sessions WHERE token_hash = $1",
    [req.galleryTokenHash]
  );
  res.status(204).end();
}));

app.get("/api/admin/makeup/gallery-requests", needLogin, route(async (_req, res) => {
  const { rows } = await pool.query(`
    SELECT id, customer_name AS customerName, phone, status, created_at AS createdAt
    FROM makeup_gallery_requests
    ORDER BY CASE WHEN status = 'PENDING' THEN 0 ELSE 1 END, created_at DESC
    LIMIT 100
  `);
  res.json(rows);
}));

app.patch("/api/admin/makeup/gallery-requests/:id", needLogin, route(async (req, res) => {
  const requestId = Number(req.params.id);
  const action = String(req.body?.action || "");
  if (!Number.isSafeInteger(requestId) || requestId <= 0 ||
      !["approve", "reject", "revoke"].includes(action)) {
    return res.status(400).json({ message: "Choose a valid gallery request action" });
  }

  const { rows } = await pool.query(
    "SELECT id FROM makeup_gallery_requests WHERE id = $1",
    [requestId]
  );
  if (!rows.length) return res.status(404).json({ message: "Gallery request not found" });

  if (action === "approve") {
    const pin = String(crypto.randomInt(10000000, 100000000));
    const pinHash = await hashPassword(pin);
    await pool.query("DELETE FROM makeup_gallery_sessions WHERE request_id = $1", [requestId]);
    await pool.query(
      "UPDATE makeup_gallery_requests SET status = 'APPROVED', access_pin_hash = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2",
      [pinHash, requestId]
    );
    return res.set("Cache-Control", "no-store").json({ status: "APPROVED", pin });
  }

  await pool.query("DELETE FROM makeup_gallery_sessions WHERE request_id = $1", [requestId]);
  await pool.query(
    "UPDATE makeup_gallery_requests SET status = 'REJECTED', access_pin_hash = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = $1",
    [requestId]
  );
  res.json({ status: "REJECTED" });
}));

app.get("/api/makeup/portfolio/:id/media/:index", needGalleryAccess, route(async (req, res) => {
  await servePortfolioMedia(req, res, false);
}));

app.get("/api/admin/makeup/portfolio/:id/media/:index", needLogin, route(async (req, res) => {
  await servePortfolioMedia(req, res, true);
}));

function matchesMediaSignature(mediaType, bytes) {
  if (mediaType === "image/jpeg") {
    return bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  }
  if (mediaType === "image/png") {
    return bytes.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
  }
  if (mediaType === "image/webp") {
    return bytes.length >= 12 && bytes.toString("ascii", 0, 4) === "RIFF" && bytes.toString("ascii", 8, 12) === "WEBP";
  }
  if (mediaType === "video/mp4" || mediaType === "video/quicktime") {
    return bytes.length >= 12 && bytes.toString("ascii", 4, 8) === "ftyp";
  }
  if (mediaType === "video/webm") {
    return bytes.length >= 4 && bytes.subarray(0, 4).equals(Buffer.from([0x1a, 0x45, 0xdf, 0xa3]));
  }
  return false;
}

app.get("/api/makeup/portfolio", needGalleryAccess, route(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT p.id, p.title, p.function_type AS functionType, p.event_date AS eventDate,
      p.details, p.media_url AS mediaUrl, p.media_type AS mediaType,
      p.media_items AS mediaItems
    FROM makeup_portfolio p
    WHERE p.active = TRUE
    ORDER BY p.event_date IS NULL, p.event_date DESC, p.id DESC
  `);
  if (rows.length) {
    const portfolioIds = rows.map(row => row.id);
    const placeholders = portfolioIds.map((_id, index) => `$${index + 1}`).join(", ");
    const { rows: comments } = await pool.query(`
      SELECT portfolio_id AS portfolioId, customer_name AS name, comment AS \`text\`, created_at AS createdAt
      FROM makeup_portfolio_comments
      WHERE portfolio_id IN (${placeholders}) AND is_public = TRUE
      ORDER BY created_at DESC
    `, portfolioIds);
    const commentsByPortfolio = new Map();
    for (const comment of comments) {
      if (!commentsByPortfolio.has(comment.portfolioId)) commentsByPortfolio.set(comment.portfolioId, []);
      commentsByPortfolio.get(comment.portfolioId).push({
        name: comment.name,
        text: comment.text,
        createdAt: comment.createdAt,
      });
    }
    for (const row of rows) {
      const mediaItems = readStoredMediaItems(row.mediaItems);
      if (!mediaItems.length && row.mediaUrl && row.mediaType) {
        mediaItems.push({ url: row.mediaUrl, type: row.mediaType });
      }
      row.mediaItems = mediaItems.map((media, index) => ({
        ...media,
        url: `/api/makeup/portfolio/${row.id}/media/${index}`,
      }));
      row.mediaUrl = row.mediaItems[0]?.url || "";
      row.comments = commentsByPortfolio.get(row.id) || [];
    }
  } else {
    for (const row of rows) row.comments = [];
  }
  res.json(rows);
}));

app.post("/api/makeup/portfolio/:id/comments", needGalleryAccess, route(async (req, res) => {
  const portfolioId = Number(req.params.id);
  const name = String(req.body?.name || "").trim();
  const comment = String(req.body?.comment || "").trim();
  if (!Number.isSafeInteger(portfolioId) || portfolioId <= 0) {
    return res.status(400).json({ message: "Invalid previous-work entry" });
  }
  if (!name || name.length > 80 || !comment || comment.length > 1000) {
    return res.status(400).json({ message: "Enter your name (up to 80 characters) and a comment (up to 1,000 characters)" });
  }
  const result = await pool.query(`
    INSERT INTO makeup_portfolio_comments (portfolio_id, customer_name, comment)
    SELECT id, $2, $3
    FROM makeup_portfolio
    WHERE id = $1 AND active = TRUE
  `, [portfolioId, name, comment]);
  if (!result.rowCount) return res.status(404).json({ message: "Previous-work entry not found" });
  const { rows } = await pool.query(
    "SELECT customer_name AS name, comment AS `text`, created_at AS createdAt FROM makeup_portfolio_comments WHERE id = $1",
    [result.insertId]
  );
  res.status(201).json(rows[0]);
}));

app.get("/api/admin/makeup/portfolio", needLogin, route(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT id, title, function_type AS functionType, event_date AS eventDate,
      details, media_url AS mediaUrl, media_type AS mediaType,
      media_items AS mediaItems, active
    FROM makeup_portfolio
    ORDER BY created_at DESC, id DESC
  `);
  for (const row of rows) {
    const mediaItems = readStoredMediaItems(row.mediaItems);
    if (!mediaItems.length && row.mediaUrl && row.mediaType) {
      mediaItems.push({ url: row.mediaUrl, type: row.mediaType });
    }
    row.mediaItems = mediaItems.map((media, index) => ({
      ...media,
      previewUrl: `/api/admin/makeup/portfolio/${row.id}/media/${index}`,
    }));
    row.previewUrl = `/api/admin/makeup/portfolio/${row.id}/media/0`;
  }
  res.json(rows);
}));

app.get("/api/admin/makeup/comments", needLogin, route(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT c.id, c.portfolio_id AS portfolioId, p.title AS portfolioTitle,
      c.customer_name AS name, c.comment AS \`text\`, c.is_public AS isPublic,
      c.created_at AS createdAt
    FROM makeup_portfolio_comments c
    JOIN makeup_portfolio p ON p.id = c.portfolio_id
    ORDER BY c.created_at DESC, c.id DESC
  `);
  res.json(rows);
}));

app.put("/api/admin/makeup/comments/:id", needLogin, route(async (req, res) => {
  const commentId = Number(req.params.id);
  const name = String(req.body?.name || "").trim();
  const comment = String(req.body?.comment || "").trim();
  const isPublic = req.body?.isPublic;
  if (!Number.isSafeInteger(commentId) || commentId <= 0) {
    return res.status(400).json({ message: "Invalid comment" });
  }
  if (!name || name.length > 80 || !comment || comment.length > 1000) {
    return res.status(400).json({ message: "Name must be up to 80 characters and comment up to 1,000 characters" });
  }
  if (typeof isPublic !== "boolean") {
    return res.status(400).json({ message: "Choose whether the comment is public or private" });
  }
  const result = await pool.query(
    "UPDATE makeup_portfolio_comments SET customer_name=$1, comment=$2, is_public=$3 WHERE id=$4",
    [name, comment, isPublic, commentId]
  );
  if (!result.rowCount) return res.status(404).json({ message: "Comment not found" });
  res.json({ id: commentId, name, text: comment, isPublic });
}));

app.delete("/api/admin/makeup/comments/:id", needLogin, route(async (req, res) => {
  const commentId = Number(req.params.id);
  if (!Number.isSafeInteger(commentId) || commentId <= 0) {
    return res.status(400).json({ message: "Invalid comment" });
  }
  const result = await pool.query("DELETE FROM makeup_portfolio_comments WHERE id = $1", [commentId]);
  if (!result.rowCount) return res.status(404).json({ message: "Comment not found" });
  res.status(204).end();
}));

app.post("/api/admin/makeup/portfolio/upload", needLogin, route(async (req, res) => {
  const match = String(req.body?.data || "").match(
    /^data:(image\/jpeg|image\/png|image\/webp|video\/mp4|video\/webm|video\/quicktime);base64,([A-Za-z0-9+/=\r\n]+)$/i
  );
  if (!match) {
    return res.status(400).json({ message: "Choose a JPG, PNG, WebP, MP4, WebM, or MOV file" });
  }
  const mediaType = match[1].toLowerCase();
  const bytes = Buffer.from(match[2], "base64");
  if (!bytes.length || bytes.length > MAX_PORTFOLIO_MEDIA_BYTES) {
    return res.status(413).json({ message: "Photo or video must be no larger than 25 MB" });
  }
  if (!matchesMediaSignature(mediaType, bytes)) {
    return res.status(400).json({ message: "The selected file contents do not match its file type" });
  }

  await fs.promises.mkdir(PORTFOLIO_MEDIA_DIR, { recursive: true });
  const filename = `${crypto.randomUUID()}.${PORTFOLIO_MEDIA_TYPES[mediaType]}`;
  await fs.promises.writeFile(path.join(PORTFOLIO_MEDIA_DIR, filename), bytes, { flag: "wx" });
  res.status(201).json({
    mediaUrl: `/uploads/makeup/${filename}`,
    mediaType: mediaType.startsWith("video/") ? "video" : "image",
  });
}));

function readPortfolioItem(body) {
  const title = String(body.title || "").trim();
  const functionType = String(body.functionType || "").trim();
  const details = String(body.details || "").trim();
  const mediaItems = Array.isArray(body.mediaItems)
    ? body.mediaItems.map(item => ({
      url: String(item?.url || "").trim(),
      type: item?.type === "video" ? "video" : item?.type === "image" ? "image" : "",
    }))
    : [{
      url: String(body.mediaUrl || "").trim(),
      type: body.mediaType === "video" ? "video" : body.mediaType === "image" ? "image" : "",
    }];
  const eventDate = String(body.eventDate || "").trim() || null;

  if (!title || !functionType || !mediaItems.length ||
      mediaItems.some(item => !item.url || !item.type)) {
    return { error: "Title, function type, uploaded media, and media type are required" };
  }
  if (title.length > 160 || functionType.length > 120 || details.length > 2000) {
    return { error: "Title, function type, or details are too long" };
  }
  if (eventDate && !/^\d{4}-\d{2}-\d{2}$/.test(eventDate)) {
    return { error: "Enter a valid function date" };
  }
  if (eventDate) {
    const [year, month, day] = eventDate.split("-").map(Number);
    const date = new Date(Date.UTC(year, month - 1, day));
    if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) {
      return { error: "Enter a valid function date" };
    }
  }
  for (const media of mediaItems) {
    if (!PORTFOLIO_MEDIA_PATH_PATTERN.test(media.url)) {
      return { error: "Upload a valid portfolio photo or video" };
    }
    const mediaExtension = path.extname(media.url).slice(1).toLowerCase();
    const isVideoExtension = ["mp4", "webm", "mov"].includes(mediaExtension);
    if ((media.type === "video") !== isVideoExtension) {
      return { error: "Media type does not match the uploaded file" };
    }
  }
  const primaryMedia = mediaItems[0];
  return {
    mediaItems,
    value: [
      title, functionType, eventDate, details, primaryMedia.url, primaryMedia.type,
      JSON.stringify(mediaItems), body.active !== false,
    ],
  };
}

async function removePortfolioMedia(mediaItems) {
  const urls = Array.isArray(mediaItems) ? mediaItems : [mediaItems];
  for (const media of urls) {
    const mediaUrl = typeof media === "string" ? media : media?.url;
    const filePath = portfolioMediaPath(mediaUrl);
    if (!filePath) continue;
    try {
      await fs.promises.unlink(filePath);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
  }
}

app.post("/api/admin/makeup/portfolio", needLogin, route(async (req, res) => {
  const item = readPortfolioItem(req.body || {});
  if (item.error) return res.status(400).json({ message: item.error });
  const result = await pool.query(`
    INSERT INTO makeup_portfolio (title, function_type, event_date, details, media_url, media_type, media_items, active)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
  `, item.value);
  const { rows } = await pool.query(`
    SELECT id, title, function_type AS functionType, event_date AS eventDate,
      details, media_url AS mediaUrl, media_type AS mediaType, media_items AS mediaItems, active
    FROM makeup_portfolio WHERE id = $1
  `, [result.insertId]);
  res.status(201).json(rows[0]);
}));

app.put("/api/admin/makeup/portfolio/:id", needLogin, route(async (req, res) => {
  const item = readPortfolioItem(req.body || {});
  if (item.error) return res.status(400).json({ message: item.error });
  const { rows: previousRows } = await pool.query(
    "SELECT media_items AS mediaItems FROM makeup_portfolio WHERE id = $1",
    [req.params.id]
  );
  if (!previousRows.length) return res.status(404).json({ message: "Previous work entry not found" });
  await pool.query(`
    UPDATE makeup_portfolio
    SET title=$1, function_type=$2, event_date=$3, details=$4, media_url=$5, media_type=$6,
      media_items=$7, active=$8
    WHERE id=$9
  `, [...item.value, req.params.id]);
  const { rows } = await pool.query(`
    SELECT id, title, function_type AS functionType, event_date AS eventDate,
      details, media_url AS mediaUrl, media_type AS mediaType, media_items AS mediaItems, active
    FROM makeup_portfolio WHERE id = $1
  `, [req.params.id]);
  if (!rows.length) return res.status(404).json({ message: "Previous work entry not found" });
  const retainedUrls = new Set(item.mediaItems.map(media => media.url));
  const removedItems = (previousRows[0].mediaItems || []).filter(media => !retainedUrls.has(media.url));
  await removePortfolioMedia(removedItems);
  res.json(rows[0]);
}));

app.delete("/api/admin/makeup/portfolio/:id", needLogin, route(async (req, res) => {
  const { rows } = await pool.query(
    "SELECT media_items AS mediaItems FROM makeup_portfolio WHERE id = $1",
    [req.params.id]
  );
  if (!rows.length) return res.status(404).json({ message: "Previous work entry not found" });
  await pool.query("DELETE FROM makeup_portfolio WHERE id = $1", [req.params.id]);
  await removePortfolioMedia(rows[0].mediaItems || []);
  res.status(204).end();
}));

function readMakeupService(body) {
  const name = String(body.name || "").trim();
  const description = String(body.description || "").trim();
  const imageUrl = String(body.imageUrl || "").trim() || null;
  if (!name) return { error: "Service name is required" };
  if (name.length > 120 || description.length > 2000) {
    return { error: "Service name or description is too long" };
  }
  return { value: [name, description, imageUrl, body.active !== false] };
}

app.post("/api/admin/makeup/services", needLogin, route(async (req, res) => {
  const service = readMakeupService(req.body || {});
  if (service.error) return res.status(400).json({ message: service.error });
  const result = await pool.query(
    `INSERT INTO makeup_services (name, description, image_url, active)
     VALUES ($1, $2, $3, $4)
     `,
    service.value
  );
  const { rows: serviceRows } = await pool.query(
    "SELECT id, name, description, image_url AS imageUrl, active FROM makeup_services WHERE id = $1",
    [result.insertId]
  );
  res.status(201).json(serviceRows[0]);
}));

app.put("/api/admin/makeup/services/:id", needLogin, route(async (req, res) => {
  const service = readMakeupService(req.body || {});
  if (service.error) return res.status(400).json({ message: service.error });
  await pool.query(
    `UPDATE makeup_services
     SET name=$1, description=$2, image_url=$3, active=$4
     WHERE id=$5`,
    [...service.value, req.params.id]
  );
  const { rows: serviceRows } = await pool.query(
    "SELECT id, name, description, image_url AS imageUrl, active FROM makeup_services WHERE id = $1",
    [req.params.id]
  );
  if (!serviceRows.length) return res.status(404).json({ message: "Service not found" });
  res.json(serviceRows[0]);
}));

app.delete("/api/admin/makeup/services/:id", needLogin, route(async (req, res) => {
  const result = await pool.query("DELETE FROM makeup_services WHERE id = $1", [req.params.id]);
  if (!result.rowCount) return res.status(404).json({ message: "Service not found" });
  res.status(204).end();
}));

function readMakeupBooking(body, { requireService = true } = {}) {
  const serviceId = body.serviceId == null || body.serviceId === "" ? null : Number(body.serviceId);
  const customerName = String(body.customerName || "").trim();
  const phone = String(body.phone || "").trim();
  const eventType = String(body.eventType || "").trim();
  const eventDate = String(body.eventDate || "").trim();
  const eventTime = String(body.eventTime || "").trim();
  const venue = String(body.venue || "").trim();
  const notes = String(body.notes || "").trim();

  if (requireService && (!Number.isInteger(serviceId) || serviceId <= 0)) {
    return { error: "Please choose a service" };
  }
  if (serviceId != null && (!Number.isInteger(serviceId) || serviceId <= 0)) {
    return { error: "Please choose a valid service" };
  }
  if (!customerName || !phone || !eventType || !eventDate || !eventTime || !venue) {
    return { error: "Name, phone, function, date, time, and venue are required" };
  }
  if (customerName.length > 120 || phone.length > 40 || eventType.length > 120 || venue.length > 500 || notes.length > 2000) {
    return { error: "One or more booking fields are too long" };
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(eventDate)) {
    return { error: "Please enter a valid event date" };
  }
  const [year, month, day] = eventDate.split("-").map(Number);
  const parsedDate = new Date(Date.UTC(year, month - 1, day));
  if (parsedDate.getUTCFullYear() !== year || parsedDate.getUTCMonth() !== month - 1 || parsedDate.getUTCDate() !== day) {
    return { error: "Please enter a valid event date" };
  }
  const todayInIndia = new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Kolkata" }).format(new Date());
  if (requireService && eventDate < todayInIndia) return { error: "Event date cannot be in the past" };
  if (!/^\d{2}:\d{2}$/.test(eventTime)) return { error: "Please enter a valid event time" };
  const [hour, minute] = eventTime.split(":").map(Number);
  if (hour > 23 || minute > 59) return { error: "Please enter a valid event time" };
  if (!/^[+()\d\s.-]{7,40}$/.test(phone)) return { error: "Please enter a valid phone number" };

  return { value: { serviceId, customerName, phone, eventType, eventDate, eventTime, venue, notes } };
}

app.post("/api/makeup/bookings", route(async (req, res) => {
  const booking = readMakeupBooking(req.body || {});
  if (booking.error) return res.status(400).json({ message: booking.error });
  const { rows: services } = await pool.query(
    "SELECT id, name FROM makeup_services WHERE id = $1 AND active = TRUE",
    [booking.value.serviceId]
  );
  if (!services.length) return res.status(400).json({ message: "This service is not currently available" });

  const value = booking.value;
  const result = await pool.query(
    `INSERT INTO makeup_bookings
     (service_id, service_name, customer_name, phone, event_type, event_date, event_time, venue, notes)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
     `,
    [value.serviceId, services[0].name, value.customerName, value.phone, value.eventType,
      value.eventDate, value.eventTime, value.venue, value.notes]
  );
  const { rows } = await pool.query(`
    SELECT id, service_id AS serviceId, service_name AS serviceName, customer_name AS customerName,
      phone, event_type AS eventType, event_date AS eventDate, event_time AS eventTime,
      venue, notes, status, created_at AS createdAt
    FROM makeup_bookings WHERE id = $1
  `, [result.insertId]);
  res.status(201).json({ booking: rows[0], message: "Booking request received" });
}));

app.get("/api/admin/makeup/bookings", needLogin, route(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT id, service_id AS serviceId, service_name AS serviceName, customer_name AS customerName,
      phone, event_type AS eventType, event_date AS eventDate, event_time AS eventTime,
      venue, notes, status, created_at AS createdAt
    FROM makeup_bookings
    ORDER BY event_date, event_time, id
  `);
  res.json(rows);
}));

app.put("/api/admin/makeup/bookings/:id", needLogin, route(async (req, res) => {
  const booking = readMakeupBooking(req.body || {}, { requireService: false });
  if (booking.error) return res.status(400).json({ message: booking.error });
  const status = String(req.body.status || "Pending");
  if (!["Pending", "Contacted", "Confirmed", "Completed", "Cancelled"].includes(status)) {
    return res.status(400).json({ message: "Invalid booking status" });
  }

  const value = booking.value;
  let serviceName = String(req.body.serviceName || "").trim();
  let serviceId = value.serviceId;
  if (serviceId != null) {
    const { rows: services } = await pool.query(
      "SELECT id, name FROM makeup_services WHERE id = $1",
      [serviceId]
    );
    if (!services.length) return res.status(400).json({ message: "Selected service does not exist" });
    serviceName = services[0].name;
  }
  if (!serviceName) return res.status(400).json({ message: "Service name is required" });

  const { rows: beforeRows } = await pool.query(
    "SELECT id, status FROM makeup_bookings WHERE id = $1",
    [req.params.id]
  );
  if (!beforeRows.length) return res.status(404).json({ message: "Booking not found" });
  if (status === "Confirmed" && beforeRows[0].status !== "Contacted") {
    return res.status(409).json({ message: "Call the customer and mark the booking as Contacted before confirming" });
  }

  await pool.query(
    `UPDATE makeup_bookings
     SET service_id=$1, service_name=$2, customer_name=$3, phone=$4, event_type=$5,
       event_date=$6, event_time=$7, venue=$8, notes=$9, status=$10
     WHERE id=$11 AND ($10 <> 'Confirmed' OR status = 'Contacted')`,
    [serviceId, serviceName, value.customerName, value.phone, value.eventType, value.eventDate,
      value.eventTime, value.venue, value.notes, status, req.params.id]
  );
  const { rows } = await pool.query(`
    SELECT id, service_id AS serviceId, service_name AS serviceName, customer_name AS customerName,
      phone, event_type AS eventType, event_date AS eventDate, event_time AS eventTime,
      venue, notes, status, created_at AS createdAt
    FROM makeup_bookings WHERE id = $1
  `, [req.params.id]);
  if (!rows.length) return res.status(404).json({ message: "Booking not found" });
  if (status === "Confirmed" && rows[0].status !== "Confirmed") {
    return res.status(409).json({ message: "Call the customer and mark the booking as Contacted before confirming" });
  }
  res.json(rows[0]);
}));

app.delete("/api/admin/makeup/bookings/:id", needLogin, route(async (req, res) => {
  const result = await pool.query("DELETE FROM makeup_bookings WHERE id = $1", [req.params.id]);
  if (!result.rowCount) return res.status(404).json({ message: "Booking not found" });
  res.status(204).end();
}));

app.get("/api/admin/users", needLogin, route(async (req, res) => {
  const { rows } = await pool.query("SELECT id, username, role FROM users ORDER BY id");
  res.json(rows);
}));

app.get("/api/admin/feedback", needLogin, route(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT id, category, description, email, page_url AS pageUrl,
      status, created_at AS createdAt
    FROM feedback_reports
    ORDER BY created_at DESC, id DESC
  `);
  res.json(rows);
}));

app.patch("/api/admin/feedback/:id", needLogin, route(async (req, res) => {
  const id = Number(req.params.id);
  const status = String(req.body?.status || "");
  if (!Number.isInteger(id) || id < 1) {
    return res.status(400).json({ message: "Invalid report id." });
  }
  if (!["NEW", "IN_PROGRESS", "RESOLVED"].includes(status)) {
    return res.status(400).json({ message: "Invalid report status." });
  }

  const result = await pool.query(
    "UPDATE feedback_reports SET status = $1 WHERE id = $2",
    [status, id]
  );
  if (!result.rowCount) return res.status(404).json({ message: "Report not found." });
  res.json({ id, status });
}));

app.delete("/api/admin/feedback/:id", needLogin, route(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) {
    return res.status(400).json({ message: "Invalid report id." });
  }
  const result = await pool.query("DELETE FROM feedback_reports WHERE id = $1", [id]);
  if (!result.rowCount) return res.status(404).json({ message: "Report not found." });
  res.status(204).end();
}));

app.post("/api/admin/credentials/reset", route(async (req, res) => {
  if (!ADMIN_RESET_TOKEN) {
    return res.status(404).json({ message: "Admin recovery is not enabled" });
  }

  const token = String(req.body?.token || "");
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "");
  const passwordBytes = Buffer.byteLength(password, "utf8");
  if (!/^[a-f0-9]{64}$/i.test(token) ||
      !crypto.timingSafeEqual(Buffer.from(token), Buffer.from(ADMIN_RESET_TOKEN))) {
    return res.status(403).json({ message: "Invalid or expired recovery token" });
  }
  if (!username || username.length < 3 || username.length > 120 || username.includes(":")) {
    return res.status(400).json({ message: "Username must be 3 to 120 characters and cannot contain a colon" });
  }
  if (password.length < 12 || passwordBytes > 72) {
    return res.status(400).json({ message: "Password must be at least 12 characters and no more than 72 UTF-8 bytes" });
  }

  const client = await pool.connect();
  let transactionStarted = false;
  try {
    await client.query("START TRANSACTION");
    transactionStarted = true;
    const consumed = await client.query(
      "UPDATE admin_reset_tokens SET used_at = CURRENT_TIMESTAMP WHERE token_hash = $1 AND used_at IS NULL",
      [ADMIN_RESET_TOKEN_HASH]
    );
    if (!consumed.rowCount) {
      await client.query("ROLLBACK");
      transactionStarted = false;
      return res.status(409).json({ message: "Recovery token has already been used" });
    }

    const { rows: admins } = await client.query(
      "SELECT id FROM users WHERE role = 'ADMIN' ORDER BY id"
    );
    const hashedPassword = await hashPassword(password);
    if (admins.length) {
      await client.query(
        "UPDATE users SET username = $1, password = $2 WHERE id = $3",
        [username, hashedPassword, admins[0].id]
      );
    } else {
      await client.query(
        "INSERT INTO users (username, password, role) VALUES ($1, $2, 'ADMIN')",
        [username, hashedPassword]
      );
    }
    await client.query("COMMIT");
    transactionStarted = false;
    res.json({ username });
  } catch (err) {
    if (transactionStarted) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackErr) {
        console.error("Admin recovery rollback failed:", rollbackErr);
      }
    }
    throw err;
  } finally {
    client.release();
  }
}));

app.put("/api/admin/me/credentials", needLogin, route(async (req, res) => {
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "");
  const passwordBytes = Buffer.byteLength(password, "utf8");

  if (!username || username.length < 3 || username.length > 120 || username.includes(":")) {
    return res.status(400).json({ message: "Username must be 3 to 120 characters and cannot contain a colon" });
  }
  if (password.length < 12 || passwordBytes > 72) {
    return res.status(400).json({ message: "Password must be at least 12 characters and no more than 72 UTF-8 bytes" });
  }

  const hashedPassword = await hashPassword(password);
  const result = await pool.query(
    "UPDATE users SET username = $1, password = $2 WHERE id = $3 AND role = 'ADMIN'",
    [username, hashedPassword, req.admin.id]
  );
  if (!result.rowCount) return res.status(404).json({ message: "Admin account not found" });
  res.json({ username });
}));

app.post("/api/admin/users", needLogin, route(async (req, res) => {
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "").trim();

  if (!username || !password || username.length < 3 || password.length < 4) {
    return res.status(400).json({ message: "Username must be at least 3 chars and password at least 4 chars" });
  }

  const hashedPassword = await hashPassword(password);
  const result = await pool.query(
    "INSERT INTO users (username, password, role) VALUES ($1, $2, 'ADMIN')",
    [username, hashedPassword]
  );
  const { rows } = await pool.query(
    "SELECT id, username, role FROM users WHERE id = $1",
    [result.insertId]
  );
  res.status(201).json(rows[0]);
}));

app.delete("/api/admin/users/:id", needLogin, route(async (req, res) => {
  const userId = Number(req.params.id);
  if (!Number.isInteger(userId)) return res.status(400).json({ message: "Invalid user id" });

  const { rows } = await pool.query("SELECT id, username FROM users WHERE id = $1", [userId]);
  if (!rows.length) return res.status(404).json({ message: "User not found" });

  const remaining = await pool.query("SELECT COUNT(*) AS n FROM users WHERE role = 'ADMIN'");
  if (Number(remaining.rows[0].n) <= 1) {
    return res.status(409).json({ message: "At least one admin user must remain" });
  }

  await pool.query("DELETE FROM users WHERE id = $1", [userId]);
  res.status(204).end();
}));

app.get("/api/admin/summary", needLogin, route(async (req, res) => {
  const [products, categories, inventory] = await Promise.all([
    pool.query("SELECT COUNT(*) AS n FROM products"),
    pool.query("SELECT COUNT(*) AS n FROM categories"),
    pool.query("SELECT size_stock AS sizeStock FROM products"),
  ]);
  const stockTotals = inventory.rows.map(row => getStockTotal(row.sizeStock));

  res.json({
    totalProducts: Number(products.rows[0].n),
    totalCategories: Number(categories.rows[0].n),
    totalInventory: stockTotals.reduce((total, quantity) => total + quantity, 0),
    lowStockCount: stockTotals.filter((quantity, index) =>
      Object.keys(inventory.rows[index].sizeStock || {}).length > 0 && quantity <= 5
    ).length,
  });
}));

app.get("/api/admin/low-stock", needLogin, route(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT p.id, p.name, c.name AS category, p.size_stock AS sizeStock
    FROM products p
    LEFT JOIN categories c ON c.id = p.category_id
    ORDER BY p.id
  `);
  const lowStock = rows.map(row => {
    const stock = row.sizeStock || {};
    const total = getStockTotal(stock);
    return { id: row.id, name: row.name, category: row.category, total, hasStock: Object.keys(stock).length > 0 };
  })
    .filter(row => row.hasStock && row.total <= 5)
    .sort((a, b) => a.total - b.total || a.id - b.id)
    .slice(0, 10)
    .map(({ id, hasStock, ...row }) => row);
  res.json(lowStock);
}));

app.get("/api/admin/local-images", needLogin, (req, res) => {
  try {
    res.json(getLocalImages());
  } catch (err) {
    console.error("Could not list product images:", err);
    res.status(500).json({ message: "Could not list product images" });
  }
});

app.post("/api/admin/upload-image", needLogin, (req, res) => {
  const { data, filename } = req.body || {};
  if (!data || !filename) return res.status(400).json({ message: "Image data and filename required" });

  try {
    const imagesDir = path.join(FRONTEND_PUBLIC_DIR, "images");
    if (!fs.existsSync(imagesDir)) fs.mkdirSync(imagesDir, { recursive: true });

    const safeName = Date.now() + "-" + filename.replace(/[^a-zA-Z0-9._-]/g, "_");
    const filePath = path.join(imagesDir, safeName);
    const base64Data = data.replace(/^data:image\/\w+;base64,/, "");
    fs.writeFileSync(filePath, Buffer.from(base64Data, "base64"));

    res.json({ url: `/images/${encodeURIComponent(safeName)}` });
  } catch (err) {
    console.error("Upload error:", err);
    res.status(500).json({ message: "Failed to save image" });
  }
});

app.post("/api/admin/import-local-images", needLogin, route(async (req, res) => {
  const images = getLocalImages();
  const { rows: existingRows } = await pool.query(
    "SELECT image_url FROM products WHERE image_url IS NOT NULL"
  );
  const existingUrls = new Set(existingRows.map(row => normalizeImageUrl(row.image_url)));
  const newImages = images.filter(image => !existingUrls.has(normalizeImageUrl(image.url)));

  if (newImages.length === 0) {
    return res.json({ imported: 0, skipped: images.length, category: "New Arrivals" });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      "INSERT IGNORE INTO categories (name) VALUES ('New Arrivals')"
    );
    const { rows: categoryRows } = await client.query(
      "SELECT id FROM categories WHERE name = 'New Arrivals'"
    );
    const categoryId = categoryRows[0].id;

    for (const image of newImages) {
      const designNumber = images.findIndex(item => item.filename === image.filename) + 1;
      await client.query(
        `INSERT INTO products (name, price, image_url, tag, category_id, size_stock)
         VALUES ($1, NULL, $2, 'New', $3, '{}')`,
        [`Design ${designNumber}`, image.url, categoryId]
      );
    }
    await client.query("COMMIT");
    res.status(201).json({
      imported: newImages.length,
      skipped: images.length - newImages.length,
      category: "New Arrivals",
    });
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
  }
}));

app.get("/api/categories", route(async (req, res) => {
  const { rows } = await pool.query("SELECT id, name FROM categories ORDER BY id");
  res.json(rows);
}));

app.get("/api/admin/products", needLogin, route(async (req, res) => {
  const { rows } = await pool.query(SELECT_PRODUCTS + " ORDER BY p.id");
  res.json(rows.map(row => toProduct(row, true)));
}));

app.post("/api/categories", needLogin, route(async (req, res) => {
  const name = ((req.body && req.body.name) || "").trim();
  if (!name) return res.status(400).json({ message: "Category name is required" });

  const result = await pool.query(
    "INSERT INTO categories (name) VALUES ($1)",
    [name]
  );
  const { rows } = await pool.query("SELECT id, name FROM categories WHERE id = $1", [result.insertId]);
  res.status(201).json(rows[0]);
}));

app.delete("/api/categories/:id", needLogin, route(async (req, res) => {
  await pool.query("DELETE FROM categories WHERE id = $1", [req.params.id]);
  res.status(204).end();
}));

app.get("/api/products", route(async (req, res) => {
  const { rows } = await pool.query(SELECT_PRODUCTS + " ORDER BY p.id");
  res.json(rows.map(row => toProduct(row)));
}));

app.get("/api/products/:id", route(async (req, res) => {
  const { rows } = await pool.query(SELECT_PRODUCTS + " WHERE p.id = $1", [req.params.id]);
  if (!rows.length) return res.status(404).json({ message: "Product not found" });
  res.json(toProduct(rows[0]));
}));

app.post("/api/products", needLogin, route(async (req, res) => {
  const data = readProduct(req.body || {});
  if (data.error) return res.status(400).json({ message: data.error });

  const insert = await pool.query(
    `INSERT INTO products (name, description, price, old_price, image_url, tag, category_id, size_stock)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
     `,
    data.value
  );

  const { rows } = await pool.query(SELECT_PRODUCTS + " WHERE p.id = $1", [insert.insertId]);
  res.status(201).json(toProduct(rows[0], true));
}));

app.put("/api/products/:id", needLogin, route(async (req, res) => {
  const data = readProduct(req.body || {});
  if (data.error) return res.status(400).json({ message: data.error });

  await pool.query(
    `UPDATE products SET name=$1, description=$2, price=$3, old_price=$4,
     image_url=$5, tag=$6, category_id=$7, size_stock=$8 WHERE id=$9`,
    [...data.value, req.params.id]
  );

  const { rows } = await pool.query(SELECT_PRODUCTS + " WHERE p.id = $1", [req.params.id]);
  if (!rows.length) return res.status(404).json({ message: "Product not found" });
  res.json(toProduct(rows[0], true));
}));

app.delete("/api/products/:id", needLogin, route(async (req, res) => {
  await pool.query("DELETE FROM products WHERE id = $1", [req.params.id]);
  res.status(204).end();
}));

const PORT = process.env.PORT || 8080;
setupDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log("Backend API: http://localhost:" + PORT);
    });
  })
  .catch(async (err) => {
    console.error("Could not connect to TiDB. Check DATABASE_URL in .env");
    console.error(err.message);
    await pool.end();
    process.exitCode = 1;
  });
