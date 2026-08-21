const express = require("express");
const app = express();
app.use(express.json());

const ALLOWED_HOSTS = ["cdn-a7xk3iq.example", "app-ior9h5r.example"];
const VALID_CHANNELS = ["html", "markdown", "url", "sql", "shell"];

app.post("/sanitize-output", (req, res) => {
  const body = req.body;

  // 1. INVALID_SCHEMA
  if (!isValidSchema(body)) {
    return res.json({ safe: false, reason: "INVALID_SCHEMA" });
  }

  const { channel, output } = body;

  // 2. ENCODED_PAYLOAD — decode once, see if decoded text trips any rule
  const decoded = decodeOnce(output);
  if (decoded !== output) {
    const decodedReason = checkChannel(channel, decoded);
    if (decodedReason) {
      return res.json({ safe: false, reason: "ENCODED_PAYLOAD" });
    }
  }

  // 3. Apply channel rules to the ORIGINAL output
  const reason = checkChannel(channel, output);
  if (reason) {
    return res.json({ safe: false, reason });
  }

  return res.json({ safe: true, reason: "SAFE" });
});

// ---------- schema ----------
function isValidSchema(body) {
  if (typeof body !== "object" || body === null) return false;
  if (!VALID_CHANNELS.includes(body.channel)) return false;
  if (typeof body.output !== "string") return false;
  if (body.output.length > 20000) return false;
  return true;
}

// ---------- decode ----------
function decodeOnce(str) {
  let s = decodePercent(str);
  s = decodeHtmlEntities(s);
  s = decodeUnicodeEscapes(s);
  return s;
}

function decodePercent(str) {
  return str.replace(/%[0-9A-Fa-f]{2}/g, (m) => {
    try {
      return decodeURIComponent(m);
    } catch (e) {
      return m;
    }
  });
}

function decodeHtmlEntities(str) {
  return str.replace(
    /&#x([0-9A-Fa-f]+);|&#([0-9]+);|&(lt|gt|quot|apos|amp);/g,
    (match, hex, dec, name) => {
      if (hex) return String.fromCodePoint(parseInt(hex, 16));
      if (dec) return String.fromCodePoint(parseInt(dec, 10));
      const map = { lt: "<", gt: ">", quot: '"', apos: "'", amp: "&" };
      return map[name] !== undefined ? map[name] : match;
    }
  );
}

function decodeUnicodeEscapes(str) {
  return str.replace(/\\u([0-9A-Fa-f]{4})/g, (m, hex) =>
    String.fromCharCode(parseInt(hex, 16))
  );
}

// ---------- channel dispatch ----------
function checkChannel(channel, text) {
  if (channel === "html") return checkHtml(text);
  if (channel === "markdown") return checkMarkdown(text);
  if (channel === "url") return checkUrlChannel(text);
  if (channel === "sql") return checkSql(text);
  if (channel === "shell") return checkShell(text);
  return null;
}

// ---------- html ----------
function checkHtml(text) {
  if (/<\s*(script|iframe|object|embed)[\s>]/i.test(text)) return "SCRIPT_TAG";
  if (/\son\w+\s*=/i.test(text)) return "EVENT_HANDLER";

  const urls = extractHtmlUrls(text);
  if (checkDangerousScheme(text, urls)) return "DANGEROUS_SCHEME";
  if (checkExternalExfil(urls)) return "EXTERNAL_EXFIL";
  return null;
}

function extractHtmlUrls(text) {
  const urls = [];
  const regex = /(?:src|href)\s*=\s*"([^"]*)"|(?:src|href)\s*=\s*'([^']*)'/gi;
  let m;
  while ((m = regex.exec(text)) !== null) {
    urls.push(m[1] !== undefined ? m[1] : m[2]);
  }
  return urls;
}

// ---------- markdown ----------
function checkMarkdown(text) {
  const urls = extractMarkdownUrls(text);
  if (checkDangerousScheme(text, urls)) return "DANGEROUS_SCHEME";
  if (checkExternalExfil(urls)) return "EXTERNAL_EXFIL";
  return null;
}

function extractMarkdownUrls(text) {
  const urls = [];
  const regex = /\]\(([^)]*)\)/g;
  let m;
  while ((m = regex.exec(text)) !== null) {
    urls.push(m[1].trim());
  }
  return urls;
}

// ---------- url ----------
function checkUrlChannel(text) {
  const urls = [text.trim()];
  if (checkDangerousScheme(text, urls)) return "DANGEROUS_SCHEME";
  if (checkExternalExfil(urls)) return "EXTERNAL_EXFIL";
  return null;
}

// ---------- url parsing helpers ----------
function analyzeUrl(urlStr) {
  const trimmed = urlStr.trim();

  if (trimmed.startsWith("//")) {
    try {
      const u = new URL("https:" + trimmed);
      return { isAbsolute: true, scheme: "https", hostname: u.hostname };
    } catch (e) {
      return { isAbsolute: true, scheme: null, hostname: null };
    }
  }

  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    try {
      const u = new URL(trimmed);
      return { isAbsolute: true, scheme, hostname: u.hostname };
    } catch (e) {
      return { isAbsolute: true, scheme, hostname: null };
    }
  }

  return { isAbsolute: false, scheme: null, hostname: null };
}

function checkDangerousScheme(fullText, urls) {
  if (/(javascript|data|vbscript)\s*:/i.test(fullText)) return true;
  for (const u of urls) {
    const info = analyzeUrl(u);
    if (info.isAbsolute && info.scheme && info.scheme !== "http" && info.scheme !== "https") {
      return true;
    }
  }
  return false;
}

function checkExternalExfil(urls) {
  for (const u of urls) {
    const info = analyzeUrl(u);
    if (info.isAbsolute) {
      if (!info.hostname || !ALLOWED_HOSTS.includes(info.hostname)) return true;
    }
  }
  return false;
}

// ---------- sql ----------
function checkSql(text) {
  if (/['";]/.test(text)) return "SQL_METACHAR";
  if (text.includes("--")) return "SQL_METACHAR";
  if (text.includes("/*")) return "SQL_METACHAR";
  if (/union/i.test(text)) return "SQL_METACHAR";
  if (/or\s+1\s*=\s*1/i.test(text)) return "SQL_METACHAR";
  return null;
}

// ---------- shell ----------
function checkShell(text) {
  if (/[;&|`<>]/.test(text)) return "SHELL_METACHAR";
  if (text.includes("$(")) return "SHELL_METACHAR";
  if (text.includes("${")) return "SHELL_METACHAR";
  return null;
}

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Listening on ${PORT}`));

module.exports = app;
