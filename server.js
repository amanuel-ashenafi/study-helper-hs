
const express = require("express");
const axios = require("axios");
const cheerio = require("cheerio");
const dns = require("node:dns").promises;
const net = require("node:net");
const http = require("node:http");
const https = require("node:https");
const path = require("node:path");

const app = express();
const PORT = process.env.PORT || 3000;

const ALLOWED_HOSTS = (
  process.env.ALLOWED_HOSTS || "example.com,www.example.com"
)
  .split(",")
  .map(host => host.trim().toLowerCase())
  .filter(Boolean);

app.disable("x-powered-by");
app.use(express.static(path.join(__dirname, "public")));

function isAllowedHost(hostname) {
  const host = hostname.toLowerCase();

  return ALLOWED_HOSTS.some(allowed =>
    host === allowed || host.endsWith("." + allowed)
  );
}

function isPublicIP(address) {
  const family = net.isIP(address);

  if (family === 4) {
    const parts = address.split(".").map(Number);
    const [a, b] = parts;

    if (
      a === 0 || a === 10 || a === 127 ||
      a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19))
    ) {
      return false;
    }

    return true;
  }

  if (family === 6) {
    const normalized = address.toLowerCase();

    if (
      normalized === "::1" ||
      normalized === "::" ||
      normalized.startsWith("fc") ||
      normalized.startsWith("fd") ||
      normalized.startsWith("fe8") ||
      normalized.startsWith("fe9") ||
      normalized.startsWith("fea") ||
      normalized.startsWith("feb") ||
      normalized.startsWith("ff")
    ) {
      return false;
    }

    // Reject IPv4-mapped IPv6 addresses.
    if (normalized.startsWith("::ffff:")) {
      return false;
    }

    return true;
  }

  return false;
}

async function validateURL(input) {
  let target;

  try {
    target = new URL(input);
  } catch {
    throw new Error("Invalid URL.");
  }

  if (!["http:", "https:"].includes(target.protocol)) {
    throw new Error("Only HTTP and HTTPS URLs are supported.");
  }

  if (target.username || target.password) {
    throw new Error("URLs containing credentials are not supported.");
  }

  if (target.port && !["80", "443"].includes(target.port)) {
    throw new Error("This destination port is not allowed.");
  }

  if (!isAllowedHost(target.hostname)) {
    throw new Error("This domain is not on the proxy allowlist.");
  }

  const addresses = await dns.lookup(target.hostname, {
    all: true,
    verbatim: true
  });

  if (
    !addresses.length ||
    addresses.some(item => !isPublicIP(item.address))
  ) {
    throw new Error("The destination resolves to a restricted IP address.");
  }

  return { target, addresses };
}

function makeAgent(addresses, secure) {
  const lookup = (hostname, options, callback) => {
    if (typeof options === "function") {
      callback = options;
      options = {};
    }

    if (options && options.all) {
      return callback(
        null,
        addresses.map(item => ({
          address: item.address,
          family: item.family
        }))
      );
    }

    callback(
      null,
      addresses[0].address,
      addresses[0].family
    );
  };

  return secure
    ? new https.Agent({ lookup, keepAlive: false })
    : new http.Agent({ lookup, keepAlive: false });
}

function proxyURL(value, baseURL) {
  if (!value) return value;

  const trimmed = value.trim();

  if (
    !trimmed ||
    trimmed.startsWith("#") ||
    /^(data:|blob:|javascript:|mailto:|tel:)/i.test(trimmed)
  ) {
    return value;
  }

  try {
    const absolute = new URL(trimmed, baseURL);

    if (!["http:", "https:"].includes(absolute.protocol)) {
      return value;
    }

    return "/browse?url=" + encodeURIComponent(absolute.href);
  } catch {
    return value;
  }
}

function rewriteCSS(css, baseURL) {
  css = css.replace(
    /url\(\s*(?:"([^"]*)"|'([^']*)'|([^)]*))\s*\)/gi,
    (match, doubleQuoted, singleQuoted, unquoted) => {
      const original =
        doubleQuoted || singleQuoted || (unquoted || "").trim();

      const rewritten = proxyURL(original, baseURL);

      return `url("${rewritten.replace(/"/g, '\\"')}")`;
    }
  );

  css = css.replace(
    /@import\s+(?:url\(\s*)?["']([^"']+)["']\s*\)?/gi,
    (match, original) => {
      return match.replace(
        original,
        proxyURL(original, baseURL)
      );
    }
  );

  return css;
}

function rewriteHTML(html, baseURL) {
  const $ = cheerio.load(html);
    // Keep the browser tab branded as NOVA Proxy
  $("title").remove();
  $("head").prepend("<title>NOVA Proxy</title>");

  // Remove base elements so they cannot override rewritten URLs.
  $("base").remove();

  const attributes = [
    "href",
    "src",
    "action",
    "poster",
    "data-src",
    "data-href",
    "formaction"
  ];

  $("*").each((_, element) => {
    const node = $(element);

    for (const attribute of attributes) {
      const value = node.attr(attribute);

      if (value) {
        node.attr(attribute, proxyURL(value, baseURL));
      }
    }

    const srcset = node.attr("srcset");

    if (srcset) {
      const rewritten = srcset
        .split(",")
        .map(item => {
          const parts = item.trim().split(/\s+/);
          parts[0] = proxyURL(parts[0], baseURL);
          return parts.join(" ");
        })
        .join(", ");

      node.attr("srcset", rewritten);
    }

    const style = node.attr("style");

    if (style) {
      node.attr("style", rewriteCSS(style, baseURL));
    }
  });

  $("style").each((_, element) => {
    const current = $(element).html();

    if (current) {
      $(element).html(rewriteCSS(current, baseURL));
    }
  });

  return $.html();
}

async function fetchPage(input) {
  let currentURL = input;

  for (let redirects = 0; redirects <= 5; redirects++) {
    const { target, addresses } = await validateURL(currentURL);

    const agent = makeAgent(addresses, target.protocol === "https:");

    let response;

    try {
      response = await axios.get(target.href, {
        httpAgent: target.protocol === "http:" ? agent : undefined,
        httpsAgent: target.protocol === "https:" ? agent : undefined,
        maxRedirects: 0,
        timeout: 15000,
        responseType: "arraybuffer",
        validateStatus: () => true,
        headers: {
          "User-Agent": "Mozilla/5.0 (compatible; SafeProxy/1.0)",
          "Accept": "text/html, text/css, image/*, */*;q=0.8"
        }
      });
    } finally {
      agent.destroy();
    }

    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.location;

      if (!location) {
        throw new Error("Invalid redirect response.");
      }

      currentURL = new URL(location, target.href).href;
      continue;
    }

    return { response, finalURL: target.href };
  }

  throw new Error("Too many redirects.");
}

app.get("/browse", async (req, res) => {
  const requestedURL = req.query.url;

  if (typeof requestedURL !== "string" || !requestedURL) {
    return res.status(400).send("A valid URL is required.");
  }

  try {
    const { response, finalURL } = await fetchPage(requestedURL);

    const contentType = response.headers["content-type"] || "";
    const body = Buffer.from(response.data);

    res.setHeader("Cache-Control", "no-store");

    if (contentType.includes("text/html")) {
      const html = rewriteHTML(body.toString("utf8"), finalURL);

      return res
        .status(response.status)
        .type("html")
        .send(html);
    }

    if (contentType.includes("text/css")) {
      const css = rewriteCSS(body.toString("utf8"), finalURL);

      return res
        .status(response.status)
        .type("text/css")
        .send(css);
    }

    res.setHeader(
      "Content-Type",
      contentType.split(";")[0] || "application/octet-stream"
    );

    return res.status(response.status).send(body);

  } catch (error) {
    console.error("Proxy error:", error.message);

    return res.status(400).send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Proxy Error</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
          body {
            background: #09090f;
            color: #fff;
            font-family: Arial, sans-serif;
            display: grid;
            place-items: center;
            min-height: 90vh;
            text-align: center;
          }
          p { color: #a1a1aa; }
        </style>
      </head>
      <body>
        <main>
          <h1>Unable to load webpage</h1>
          <p>${escapeHTML(error.message)}</p>
          <a href="/" style="color:#8b5cf6">Go home</a>
        </main>
      </body>
      </html>
    `);
  }
});

function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, character => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[character]);
}

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Proxy server running on port ${PORT}`);
});
