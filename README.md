# Browser DLP — Data Loss Prevention for AI Chat Platforms

A Chrome extension + Node.js backend that monitors and prevents sensitive corporate data from being pasted into AI chat services like ChatGPT, Claude, Gemini, DeepSeek, Perplexity, and Grok.

---

## How It Works

1. **Content script** (`content.js`) runs inside supported AI chat pages and intercepts text before it is submitted.
2. When text is detected, the extension checks for:
   - A known **company name or domain** in the prompt (used as context).
   - If a company is found, it scans for **DLP keywords** (e.g., `salary`, `API key`, `source code`) across eight categories.
   - It also runs **regex patterns** to catch structured secrets like AWS keys, JWTs, credit-card numbers, Aadhaar, PAN, and IP addresses.
3. If sensitive data is found, a **warning dialog** appears with:
   - A list of detected issues grouped by category.
   - A **sanitized version** of the text with sensitive values redacted.
   - Options to copy the sanitized text, replace the prompt with it, or cancel the submission.
4. All violations are sent to a **backend server** (`server.js`) and stored in `violations.json` (up to 1 000 entries).
5. A **dashboard** (`dashboard.html`) shows real-time stats, violation history, and allows CSV export.

---

## Monitored AI Platforms

| Platform | URL Pattern |
|---|---|
| ChatGPT / OpenAI | `chatgpt.com`, `openai.com` |
| Claude | `claude.ai` |
| Gemini | `gemini.google.com` |
| DeepSeek | `deepseek.com` |
| Perplexity | `perplexity.ai` |
| Grok | `grok.com`, `grok.x.com` |

---

## Detection Categories

| Category | Examples |
|---|---|
| Internal Operations | `confidential`, `internal use only`, `SOP`, `deployment plan` |
| Financial Data | `P&L`, `SWIFT`, `invoice`, `credit card number`, `IBAN` |
| Employee / HR | `salary`, `Aadhaar`, `SSN`, `offer letter`, `performance appraisal` |
| IT Systems | `password`, `API key`, `private key`, `.env`, `VPN configuration` |
| Legal / Compliance | `NDA`, `GDPR`, `HIPAA`, `intellectual property`, `risk assessment` |
| Research / IP | `source code`, `algorithm`, `patent`, `model weights`, `blueprint` |
| Customer / Partner Data | `PII`, `customer database`, `partner agreement`, `CRM export` |
| Risk Indicators | `data exfiltration`, `dropbox`, `google drive`, `data breach` |
| Code / DevOps | `aws_secret_access_key`, `MONGO_URI`, `firebase_key` |

**Regex patterns:** credit cards, email addresses, PAN (India), Aadhaar, IP addresses, AWS access keys, JWT tokens.

---

## Project Structure

```
Browser-DLP/
├── manifest.json       # Chrome extension manifest (MV3)
├── content.js          # Content script: detection, sanitization, warning UI
├── server.js           # Express backend: stores and serves violations
├── dashboard.html      # Admin dashboard (served by backend)
├── violations.json     # Persistent violation log (auto-created)
└── package.json        # Node.js dependencies
```

---

## Prerequisites

- **Node.js** 14 or later
- **Google Chrome** (or Chromium-based browser)

---

## Setup

### 1. Start the backend server

```bash
npm install
npm start          # production
npm run dev        # development (auto-restart with nodemon)
```

The server starts on **http://localhost:8080**.

### 2. Load the Chrome extension

1. Open Chrome and navigate to `chrome://extensions`.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `Browser-DLP` folder.
4. The extension is now active on all supported AI platforms.

### 3. Open the dashboard

Navigate to **http://localhost:8080** in your browser, or open `dashboard.html` directly.

---

## Dashboard Features

- **Summary cards** — total violations, unique users, most common violation type, today's count.
- **Violations table** — timestamp, username, IP address, violation type, detected value, platform, and prompt snippet.
- **Filtering** — search across all fields or filter by violation type.
- **Auto-refresh** — data reloads every 10 seconds.
- **CSV export** — download all violations as a spreadsheet.

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/violations` | List violations (supports `startDate`, `endDate`, `user`, `type`, `platform` filters) |
| `POST` | `/api/violations` | Record a new violation |
| `GET` | `/api/stats` | Aggregated statistics |
| `GET` | `/api/users/:username/violations` | Violations for a specific user |
| `DELETE` | `/api/violations/:id` | Delete a violation by ID |
| `DELETE` | `/api/violations` | Clear all violations |
| `GET` | `/api/export` | Download violations as CSV |
| `GET` | `/health` | Health check |

---

## Configuration

### Adding company domains

Edit the `COMPANY_DOMAINS` object in `content.js` to add your organisation's domain. Detection only triggers when a recognised company name or domain is present in the prompt.

```js
const COMPANY_DOMAINS = {
  'yourcompany.com': 'Your Company',
  // ...
};
```

### Adjusting detection keywords

Extend or modify `DLP_KEYWORDS.dlp_keywords` in `content.js` to add custom keyword categories.

### Backend port

Change the `PORT` constant at the top of `server.js` (default `8080`). Remember to update the `host_permissions` in `manifest.json` and the `API_URL` in `dashboard.html` to match.

---

## Technology Stack

| Component | Technology |
|---|---|
| Browser extension | JavaScript, Chrome MV3 |
| Backend | Node.js, Express |
| Dashboard | HTML, Tailwind CSS |
| Storage | JSON file (`violations.json`) |

---

## License

MIT
