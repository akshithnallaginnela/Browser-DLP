// DLP Monitor - Enhanced with Intelligent Keyword Detection (Fixed)
console.log('🚀 DLP Monitor: Extension loaded with Intelligent Keyword Detection');

// Configuration
const CHECK_DELAY = 500;
const RETRY_DELAY = 1500;
const MAX_RETRIES = 10;

let retryCount = 0;

// Utility: Debounce function
function debounce(func, wait) {
  let timeout;
  return function executedFunction(...args) {
    clearTimeout(timeout);
    timeout = setTimeout(() => func(...args), wait);
  };
}

// === EMBEDDED DLP KEYWORDS (Fallback + Primary) ===
const DLP_KEYWORDS = {
  dlp_keywords: {
    internal_operations: [
      "confidential", "internal use only", "do not distribute", "restricted",
      "company proprietary", "non-public", "for internal circulation",
      "official use only", "sensitive", "trade secret", "classified",
      "executive communication", "private and confidential", "restricted access",
      "draft - do not share", "internal document", "not for external distribution",
      "nda protected", "workflow", "process documentation", "internal policy",
      "standard operating procedure", "SOP", "internal audit", "incident report",
      "internal ticket", "internal meeting minutes", "performance review",
      "employee evaluation", "vendor contract", "project roadmap", "R&D plan",
      "product roadmap", "beta release", "deployment plan", "release notes",
      "debug log", "build configuration", "source repository", "jira ticket"
    ],
    financial_data: [
      "balance sheet", "P&L", "profit and loss", "income statement",
      "general ledger", "revenue forecast", "budget plan", "quarterly report",
      "financial statement", "cost analysis", "pricing model", "invoice",
      "billing data", "bank statement", "wire transfer", "SWIFT",
      "account payable", "account receivable", "payment details", "PAN",
      "credit card number", "CVV", "IFSC", "SWIFT code", "IBAN",
      "bank account number", "cardholder name", "transaction id", "UPI id",
      "GST number", "tax id", "TIN", "CIN"
    ],
    employee_hr: [
      "employee id", "employee record", "HR confidential", "salary",
      "compensation", "payroll", "bonus", "CTC", "payout",
      "attendance report", "leave balance", "performance appraisal",
      "background verification", "ID proof", "Aadhaar", "PAN",
      "passport number", "driver license", "SSN", "medical record",
      "emergency contact", "training record", "exit interview",
      "recruitment data", "candidate resume", "offer letter",
      "joining form", "termination letter"
    ],
    it_systems: [
      "password", "passphrase", "secret key", "access token", "API key",
      "client secret", "private key", "public key", "ssh key",
      "encryption key", "auth token", "jwt", "bearer token",
      "config.yml", ".env", "database credentials", "root access",
      "admin login", "VPN configuration", "internal server", "internal IP",
      "localhost", "staging", "production server", "kubernetes",
      "dockerfile", "gitlab", "bitbucket", "jira", "confluence",
      "vpn", "okta", "sso", "aws", "azure", "gcp", "slack workspace",
      "internal endpoint", "webhook", "internal API"
    ],
    legal_compliance: [
      "non-disclosure agreement", "NDA", "master service agreement", "MSA",
      "statement of work", "SOW", "contract", "legal review",
      "intellectual property", "IP rights", "license agreement",
      "confidentiality clause", "GDPR", "HIPAA", "SOX", "ISO27001",
      "PCI-DSS", "data protection policy", "compliance audit",
      "regulatory filing", "privacy notice", "terms of service",
      "risk assessment"
    ],
    research_ip: [
      "source code", "prototype", "design document", "architecture diagram",
      "technical specification", "test plan", "API documentation",
      "algorithm", "machine learning model", "training data", "dataset",
      "model weights", "patent", "research report", "lab notes",
      "internal experiment", "formula", "chemical composition",
      "engineering drawing", "blueprint"
    ],
    customer_partner_data: [
      "customer database", "client list", "crm export", "user data",
      "PII", "PII data", "email list", "phone number", "address",
      "customer id", "support ticket", "case number", "complaint details",
      "customer feedback", "vendor info", "partner agreement",
      "supplier data", "NDA with vendor", "partner portal"
    ],
    risk_indicators: [
      "upload to external drive", "sent to gmail.com", "unauthorized access",
      "data leak", "external share", "public link", "data exfiltration",
      "file transfer", "ftp", "dropbox", "google drive", "onedrive",
      "mega.nz", "we transfer", "usb device", "email attachment",
      "compressed archive", ".zip", ".7z", ".rar", "data breach",
      "incident", "security alert"
    ],
    code_devops: [
      "github", "gitlab", "bitbucket", "token=", "aws_secret_access_key",
      "aws_access_key_id", "gcp_service_account", "az_connection_string",
      "firebase_key", "twilio_sid", "smtp_password", "DATABASE_URL",
      "MONGO_URI", "POSTGRES_USER", "POSTGRES_PASSWORD"
    ]
  },
  regex_patterns: {
    credit_card: "(?:\\d[ -]*?){13,16}",
    email: "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}",
    pan_india: "[A-Z]{5}[0-9]{4}[A-Z]{1}",
    aadhaar: "\\b\\d{4}\\s\\d{4}\\s\\d{4}\\b",
    ip_address: "\\b\\d{1,3}(\\.\\d{1,3}){3}\\b",
    aws_key: "AKIA[0-9A-Z]{16}",
    jwt_token: "eyJ[A-Za-z0-9_-]+?\\.[A-Za-z0-9_-]+?\\.[A-Za-z0-9_-]+"
  }
};

console.log('✅ DLP Keywords loaded (embedded mode)');

// === COMPANY DOMAIN MAPPING ===
const COMPANY_DOMAINS = {
  'microsoft.com': 'Microsoft',
  'google.com': 'Google',
  'amazon.com': 'Amazon',
  'apple.com': 'Apple',
  'facebook.com': 'Meta',
  'meta.com': 'Meta',
  'netflix.com': 'Netflix',
  'tesla.com': 'Tesla',
  'nvidia.com': 'NVIDIA',
  'intel.com': 'Intel',
  'oracle.com': 'Oracle',
  'ibm.com': 'IBM',
  'cisco.com': 'Cisco',
  'adobe.com': 'Adobe',
  'salesforce.com': 'Salesforce',
  'sap.com': 'SAP',
  'accenture.com': 'Accenture',
  'infosys.com': 'Infosys',
  'tcs.com': 'TCS',
  'wipro.com': 'Wipro',
  'hcltech.com': 'HCL',
  'techmahindra.com': 'Tech Mahindra',
  'cognizant.com': 'Cognizant',
  'dell.com': 'Dell',
  'hp.com': 'HP',
  'lenovo.com': 'Lenovo',
  'samsung.com': 'Samsung',
  'sony.com': 'Sony',
  'siemens.com': 'Siemens',
  'ge.com': 'GE',
  'bosch.com': 'Bosch',
  'philips.com': 'Philips',
  'oxford.in': 'Oxford University',
  'netcracker.com': 'Netcracker'
};

// === INTELLIGENT SANITIZATION ENGINE ===
function intelligentSanitize(text) {
  let sanitized = text;
  const detections = [];
  
  // Step 1: Detect Company Names/Domains in the text
  const detectedCompanies = [];
  for (const [domain, companyName] of Object.entries(COMPANY_DOMAINS)) {
    // Check for domain
    const domainRegex = new RegExp(domain.replace(/\./g, '\\.'), 'gi');
    // Check for company name
    const companyRegex = new RegExp(`\\b${companyName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'gi');
    
    if (domainRegex.test(text) || companyRegex.test(text)) {
      detectedCompanies.push({ domain, name: companyName });
    }
  }

  // If no company detected, skip keyword checking
  if (detectedCompanies.length === 0) {
    console.log('ℹ️ No company context detected, skipping keyword check');
    return { sanitized: text, detections: [], hasSensitiveData: false };
  }

  console.log(`🏢 Detected companies: ${detectedCompanies.map(c => c.name).join(', ')}`);

  // Step 2: Check for DLP Keywords (only if company is present)
  const allKeywords = [];
  for (const [category, keywords] of Object.entries(DLP_KEYWORDS.dlp_keywords)) {
    if (Array.isArray(keywords)) {
      allKeywords.push(...keywords.map(k => ({ keyword: k, category })));
    }
  }

  // Sanitize DLP Keywords
  allKeywords.forEach(({ keyword, category }) => {
    // Escape special regex characters in keyword
    const escapedKeyword = keyword.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const keywordRegex = new RegExp(`\\b${escapedKeyword}\\b`, 'gi');
    const matches = text.match(keywordRegex);
    
    if (matches) {
      matches.forEach(match => {
        // Create masked version
        const prefix = match.substring(0, Math.min(3, match.length)).toUpperCase();
        const masked = `[REDACTED_${category.toUpperCase()}_${prefix}***]`;
        
        // Replace in sanitized text
        const matchRegex = new RegExp(`\\b${match.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'gi');
        sanitized = sanitized.replace(matchRegex, masked);
        
        detections.push({
          type: `DLP_KEYWORD_${category.toUpperCase()}`,
          original: match,
          sanitized: masked,
          category: category,
          context: detectedCompanies.map(c => c.name).join(', ')
        });
      });
    }
  });

  // Step 3: Apply Regex Pattern Detection
  for (const [patternName, pattern] of Object.entries(DLP_KEYWORDS.regex_patterns)) {
    try {
      const regex = new RegExp(pattern, 'g');
      const matches = text.match(regex);
      
      if (matches) {
        matches.forEach(match => {
          const prefix = match.substring(0, Math.min(3, match.length));
          const masked = `[REDACTED_${patternName.toUpperCase()}_${prefix}***]`;
          
          // Escape special characters in match for replacement
          const escapedMatch = match.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          sanitized = sanitized.replace(new RegExp(escapedMatch, 'g'), masked);
          
          detections.push({
            type: `PATTERN_${patternName.toUpperCase()}`,
            original: match,
            sanitized: masked,
            category: patternName,
            context: detectedCompanies.map(c => c.name).join(', ')
          });
        });
      }
    } catch (e) {
      console.error(`Error processing pattern ${patternName}:`, e);
    }
  }

  // Step 4: Sanitize Domains (but keep company names visible)
  detectedCompanies.forEach(({ domain, name }) => {
    const domainRegex = new RegExp(domain.replace(/\./g, '\\.'), 'gi');
    if (domainRegex.test(sanitized)) {
      const masked = `[DOMAIN:${name}]`;
      sanitized = sanitized.replace(domainRegex, masked);
      
      detections.push({
        type: 'COMPANY_DOMAIN',
        original: domain,
        sanitized: masked,
        category: 'domain',
        context: name
      });
    }
  });

  return {
    sanitized,
    detections,
    hasSensitiveData: detections.length > 0,
    detectedCompanies: detectedCompanies.map(c => c.name)
  };
}

// === ENHANCED WARNING DIALOG ===
function showSanitizationWarning(result, originalText) {
  createCustomWarningDialog(result, originalText);
}

// === CUSTOM DIALOG WITH ACTIONS ===
function createCustomWarningDialog(result, originalText) {
  const existingDialog = document.getElementById('dlp-warning-dialog');
  if (existingDialog) existingDialog.remove();
  
  const dialog = document.createElement('div');
  dialog.id = 'dlp-warning-dialog';
  dialog.innerHTML = `
    <div style="
      position: fixed;
      top: 50%;
      left: 50%;
      transform: translate(-50%, -50%);
      background: white;
      border-radius: 12px;
      box-shadow: 0 20px 60px rgba(0,0,0,0.3);
      z-index: 999999;
      max-width: 800px;
      width: 90%;
      max-height: 85vh;
      overflow: auto;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    ">
      <!-- Header -->
      <div style="
        background: linear-gradient(135deg, #dc2626 0%, #991b1b 100%);
        color: white;
        padding: 20px;
        border-radius: 12px 12px 0 0;
      ">
        <div style="display: flex; align-items: center; gap: 12px;">
          <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
            <line x1="12" y1="9" x2="12" y2="13"/>
            <line x1="12" y1="17" x2="12.01" y2="17"/>
          </svg>
          <div>
            <h2 style="margin: 0; font-size: 20px; font-weight: 600;">🚨 DLP Alert: Sensitive Data Detected</h2>
            <p style="margin: 4px 0 0 0; font-size: 14px; opacity: 0.9;">
              Found ${result.detections.length} security issue(s) in ${result.detectedCompanies.join(', ')} context
            </p>
          </div>
        </div>
      </div>
      
      <!-- Company Context -->
      ${result.detectedCompanies.length > 0 ? `
      <div style="padding: 16px 20px; background: #eff6ff; border-bottom: 1px solid #dbeafe;">
        <div style="display: flex; align-items: center; gap: 8px;">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#2563eb" stroke-width="2">
            <rect x="3" y="3" width="7" height="7"/>
            <rect x="14" y="3" width="7" height="7"/>
            <rect x="14" y="14" width="7" height="7"/>
            <rect x="3" y="14" width="7" height="7"/>
          </svg>
          <strong style="color: #1e40af; font-size: 14px;">Company Context Detected:</strong>
          <span style="color: #2563eb; font-size: 14px;">${result.detectedCompanies.join(', ')}</span>
        </div>
      </div>
      ` : ''}
      
      <!-- Detections by Category -->
      <div style="padding: 20px; background: #fef2f2; max-height: 300px; overflow-y: auto;">
        <h3 style="margin: 0 0 12px 0; font-size: 14px; font-weight: 600; color: #991b1b;">
          🔍 Detected Sensitive Information:
        </h3>
        ${groupDetectionsByCategory(result.detections)}
      </div>
      
      <!-- Sanitized Output -->
      <div style="padding: 20px; background: #f0fdf4;">
        <h3 style="margin: 0 0 12px 0; font-size: 14px; font-weight: 600; color: #059669;">
          ✅ Sanitized Version (Safe to Use):
        </h3>
        <textarea 
          id="dlp-sanitized-text" 
          readonly
          style="
            width: 100%;
            min-height: 120px;
            padding: 12px;
            border: 2px solid #059669;
            border-radius: 8px;
            font-family: 'Courier New', monospace;
            font-size: 13px;
            background: white;
            color: #333;
            resize: vertical;
          "
        >${result.sanitized}</textarea>
      </div>
      
      <!-- Actions -->
      <div style="padding: 20px; display: flex; gap: 12px; flex-wrap: wrap; border-top: 1px solid #e5e7eb;">
        <button id="dlp-copy-sanitized" style="
          flex: 1;
          min-width: 150px;
          padding: 12px 20px;
          background: linear-gradient(135deg, #059669 0%, #047857 100%);
          color: white;
          border: none;
          border-radius: 8px;
          font-weight: 600;
          cursor: pointer;
          font-size: 14px;
          transition: transform 0.2s;
        ">
          📋 Copy Sanitized Text
        </button>
        <button id="dlp-use-sanitized" style="
          flex: 1;
          min-width: 150px;
          padding: 12px 20px;
          background: linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%);
          color: white;
          border: none;
          border-radius: 8px;
          font-weight: 600;
          cursor: pointer;
          font-size: 14px;
          transition: transform 0.2s;
        ">
          ✓ Use Sanitized Version
        </button>
        <button id="dlp-cancel" style="
          flex: 1;
          min-width: 150px;
          padding: 12px 20px;
          background: #f3f4f6;
          color: #374151;
          border: 2px solid #d1d5db;
          border-radius: 8px;
          font-weight: 600;
          cursor: pointer;
          font-size: 14px;
          transition: transform 0.2s;
        ">
          ✗ Cancel
        </button>
      </div>
      
      <!-- Warning Footer -->
      <div style="padding: 16px 20px; background: #fef2f2; border-radius: 0 0 12px 12px; border-top: 1px solid #fee2e2;">
        <p style="margin: 0; font-size: 12px; color: #991b1b; text-align: center;">
          ⚠️ Using original text may violate ${result.detectedCompanies.join(', ')} data security policies
        </p>
      </div>
    </div>
    
    <!-- Backdrop -->
    <div style="
      position: fixed;
      top: 0;
      left: 0;
      right: 0;
      bottom: 0;
      background: rgba(0, 0, 0, 0.5);
      z-index: 999998;
    "></div>
  `;
  
  document.body.appendChild(dialog);
  
  // Add hover effects
  const buttons = dialog.querySelectorAll('button');
  buttons.forEach(btn => {
    btn.addEventListener('mouseenter', () => btn.style.transform = 'translateY(-2px)');
    btn.addEventListener('mouseleave', () => btn.style.transform = 'translateY(0)');
  });
  
  // Button actions
  document.getElementById('dlp-copy-sanitized').onclick = () => {
    const textarea = document.getElementById('dlp-sanitized-text');
    textarea.select();
    document.execCommand('copy');
    showToastNotification('✅ Sanitized text copied to clipboard!', 'success');
  };
  
  document.getElementById('dlp-use-sanitized').onclick = () => {
    const inputElement = findInputElement();
    if (inputElement) {
      if (inputElement.tagName === 'TEXTAREA' || inputElement.tagName === 'INPUT') {
        inputElement.value = result.sanitized;
      } else {
        inputElement.textContent = result.sanitized;
        inputElement.innerText = result.sanitized;
      }
      inputElement.dispatchEvent(new Event('input', { bubbles: true }));
    }
    dialog.remove();
    showToastNotification('✅ Sanitized text applied', 'success');
  };
  
  document.getElementById('dlp-cancel').onclick = () => {
    dialog.remove();
  };
}

// Group detections by category for better display
function groupDetectionsByCategory(detections) {
  const grouped = {};
  
  detections.forEach(d => {
    if (!grouped[d.category]) {
      grouped[d.category] = [];
    }
    grouped[d.category].push(d);
  });
  
  let html = '';
  for (const [category, items] of Object.entries(grouped)) {
    html += `
      <div style="background: white; border-radius: 8px; padding: 12px; margin-bottom: 12px; border-left: 4px solid #dc2626;">
        <div style="font-weight: 600; color: #dc2626; margin-bottom: 8px; text-transform: capitalize;">
          ${category.replace(/_/g, ' ')} (${items.length} detected)
        </div>
        ${items.map(item => `
          <div style="margin-left: 16px; margin-bottom: 6px; font-size: 13px;">
            <span style="color: #991b1b; text-decoration: line-through;">${item.original}</span>
            <span style="color: #059669;"> → ${item.sanitized}</span>
          </div>
        `).join('')}
      </div>
    `;
  }
  
  return html;
}

// Toast notification system
function showToastNotification(message, type = 'success') {
  const toast = document.createElement('div');
  toast.style.cssText = `
    position: fixed;
    top: 20px;
    right: 20px;
    background: ${type === 'success' ? '#10b981' : '#ef4444'};
    color: white;
    padding: 16px 24px;
    border-radius: 8px;
    box-shadow: 0 10px 25px rgba(0,0,0,0.2);
    z-index: 9999999;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    font-size: 14px;
    font-weight: 500;
    animation: slideIn 0.3s ease-out;
  `;
  toast.textContent = message;
  
  document.body.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transition = 'opacity 0.3s';
    setTimeout(() => toast.remove(), 300);
  }, 3000);
}

// === LOG VIOLATION TO BACKEND ===
async function logViolation(detection, fullText, sanitizedText, companies) {
  try {
    let userIP = 'N/A';
    
    try {
      const response = await fetch('https://api.ipify.org?format=json', { cache: 'no-store' });
      if (response.ok) {
        const data = await response.json();
        userIP = data.ip;
      }
    } catch (e) {
      console.log('IP detection skipped');
    }

    const violation = {
      timestamp: new Date().toISOString(),
      platform: window.location.hostname,
      url: window.location.href,
      violationType: detection.type,
      category: detection.category,
      detectedValue: detection.original,
      sanitizedValue: detection.sanitized,
      companyContext: companies.join(', '),
      promptSnippet: fullText.substring(0, 200),
      sanitizedSnippet: sanitizedText.substring(0, 200),
      userAgent: navigator.userAgent,
      username: await getUserIdentifier(),
      userIP: userIP
    };
    
    await fetch('http://localhost:8080/api/violations', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(violation)
    });
    
    console.log('✅ Violation logged to dashboard');
  } catch (error) {
    console.error('Failed to log violation:', error);
  }
}

async function getUserIdentifier() {
  try {
    if (typeof chrome !== 'undefined' && chrome.identity) {
      const userInfo = await chrome.identity.getProfileUserInfo();
      if (userInfo.email) return userInfo.email;
    }
  } catch (e) {}
  
  let userId = localStorage.getItem('dlp_user_id');
  if (!userId) {
    userId = 'user_' + Math.random().toString(36).substr(2, 9);
    localStorage.setItem('dlp_user_id', userId);
  }
  return userId;
}

// === DLP CHECKING ===
function checkForSensitiveData(text) {
  if (!text || typeof text !== 'string' || text.length < 5) return false;
  
  const result = intelligentSanitize(text);
  
  if (result.hasSensitiveData) {
    result.detections.forEach(detection => {
      logViolation(detection, text, result.sanitized, result.detectedCompanies);
    });
    
    showSanitizationWarning(result, text);
    
    console.warn(`🔴 DLP Monitor: Found ${result.detections.length} sensitive items in ${result.detectedCompanies.join(', ')} context`);
    return true;
  }
  
  return false;
}

// Platform-specific selectors (ENHANCED FOR GEMINI)
const PLATFORM_SELECTORS = {
  'openai.com': ['textarea[id*="prompt"]', 'textarea#prompt-textarea', 'div#prompt-textarea[contenteditable="true"]'],
  'chatgpt.com': ['textarea[id*="prompt"]', 'textarea#prompt-textarea', 'div#prompt-textarea[contenteditable="true"]'],
  'claude.ai': ['[data-testid="chat-input"]', '.ProseMirror[contenteditable="true"]', 'div[contenteditable="true"]'],
  'gemini.google.com': [
    '.ql-editor[contenteditable="true"]', 
    'rich-textarea[contenteditable="true"]',
    '[contenteditable="true"][data-placeholder]',
    '.input-area [contenteditable="true"]',
    'div[contenteditable="true"].ql-editor'
  ],
  'deepseek.com': ['[data-testid="chat-input"]', '.ProseMirror[contenteditable="true"]', 'textarea'],
  'perplexity.ai': ['textarea[placeholder*="Ask"]', 'textarea[rows]', '[role="textbox"]'],
  'grok.com': ['textarea', '[contenteditable="true"]', '[role="textbox"]']
};

const FALLBACK_SELECTORS = [
  'textarea[placeholder*="message" i]',
  'textarea[rows]',
  '[contenteditable="true"][role="textbox"]',
  '[contenteditable="true"]',
  'textarea'
];

function findInputElement() {
  const hostname = window.location.hostname;
  
  // Try platform-specific selectors first
  for (const [domain, selectors] of Object.entries(PLATFORM_SELECTORS)) {
    if (hostname.includes(domain)) {
      for (const selector of selectors) {
        const elements = document.querySelectorAll(selector);
        for (const element of elements) {
          if (isElementVisible(element)) {
            console.log(`✅ Found input element for ${domain} with selector: ${selector}`);
            return element;
          }
        }
      }
    }
  }
  
  // Try fallback selectors
  for (const selector of FALLBACK_SELECTORS) {
    const elements = document.querySelectorAll(selector);
    for (const element of elements) {
      if (isElementVisible(element)) {
        console.log(`✅ Found input element with fallback selector: ${selector}`);
        return element;
      }
    }
  }
  
  console.warn('⚠️ No input element found');
  return null;
}

function isElementVisible(element) {
  if (!element) return false;
  const style = window.getComputedStyle(element);
  const rect = element.getBoundingClientRect();
  return style.display !== 'none' && 
         style.visibility !== 'hidden' && 
         rect.width > 0 && 
         rect.height > 0;
}

function getTextContent(element) {
  if (!element) return '';
  
  // For contenteditable divs (like Gemini)
  if (element.contentEditable === 'true') {
    return element.innerText?.trim() || element.textContent?.trim() || '';
  }
  
  // For textarea and input elements
  return element.value || element.textContent?.trim() || element.innerText?.trim() || '';
}

let lastCheckedText = '';
let currentInput = null;

function attachMonitoring(inputElement) {
  if (!inputElement || inputElement.dataset.dlpMonitorAttached === 'true') return false;
  
  inputElement.dataset.dlpMonitorAttached = 'true';
  currentInput = inputElement;
  
  console.log('✅ DLP Monitor: Attached to input element');
  console.log('   Element type:', inputElement.tagName);
  console.log('   ContentEditable:', inputElement.contentEditable);
  
  const checkContent = () => {
    const currentText = getTextContent(inputElement);
    if (currentText && currentText !== lastCheckedText && currentText.length > 5) {
      lastCheckedText = currentText;
      checkForSensitiveData(currentText);
    }
  };
  
  const debouncedCheck = debounce(checkContent, CHECK_DELAY);
  
  // Add multiple event listeners for better coverage
  const events = ['input', 'keyup', 'change', 'blur', 'paste', 'DOMSubtreeModified'];
  events.forEach(event => {
    inputElement.addEventListener(event, debouncedCheck, true);
  });
  
  return true;
}

function initialize() {
  const inputElement = findInputElement();
  if (inputElement) {
    const attached = attachMonitoring(inputElement);
    if (attached) {
      console.log('✅ DLP Monitor initialized successfully');
      console.log('   Platform:', window.location.hostname);
      console.log('   Keywords loaded: Yes (embedded mode)');
    }
  } else if (retryCount < MAX_RETRIES) {
    retryCount++;
    console.log(`⏳ Retry ${retryCount}/${MAX_RETRIES}: Looking for input element...`);
    setTimeout(initialize, RETRY_DELAY);
  } else {
    console.warn('❌ DLP Monitor: Could not find input element after max retries');
  }
}

// Initialize with multiple triggers
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initialize);
} else {
  initialize();
}

// Additional initialization after page load (for dynamic content)
window.addEventListener('load', () => {
  setTimeout(initialize, 2000);
});

// MutationObserver to detect dynamically added input elements
const observer = new MutationObserver(() => {
  if (!currentInput || !document.contains(currentInput)) {
    console.log('🔄 Input element changed, reinitializing...');
    currentInput = null;
    initialize();
  }
});

observer.observe(document.body, {
  childList: true,
  subtree: true
});

console.log('🎯 DLP Monitor: Intelligent Keyword Detection Active (Embedded Mode)');