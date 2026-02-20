/*
Gmail Extension - Popup Script
Handles UI interactions and result display
*/

// Load settings on popup open
document.addEventListener('DOMContentLoaded', () => {
  loadSettings();
  loadStatistics();
  listenForAnalysisResults();
});

/**
 * Load saved settings
 */
function loadSettings() {
  chrome.storage.local.get(['apiUrl', 'autoAnalyze'], (items) => {
    if (items.apiUrl) {
      document.getElementById('apiUrl').value = items.apiUrl;
    }
    if (items.autoAnalyze) {
      document.getElementById('autoAnalyze').checked = items.autoAnalyze;
    }
  });
}

/**
 * Save settings
 */
document.getElementById('saveBtn').addEventListener('click', () => {
  const apiUrl = document.getElementById('apiUrl').value;
  const autoAnalyze = document.getElementById('autoAnalyze').checked;
  
  chrome.storage.local.set({
    apiUrl,
    autoAnalyze
  });
  
  const btn = document.getElementById('saveBtn');
  btn.textContent = '✅ Saved!';
  btn.disabled = true;
  
  setTimeout(() => {
    btn.textContent = 'Save Settings';
    btn.disabled = false;
  }, 2000);
});

/**
 * Load analysis statistics
 */
function loadStatistics() {
  chrome.storage.local.get(['analysisLog'], (items) => {
    const log = items.analysisLog || [];
    const phishingCount = log.filter(e => e.isPhishing).length;
    
    document.getElementById('totalCount').textContent = log.length;
    document.getElementById('phishingCount').textContent = phishingCount;
  });
}

/**
 * Listen for analysis results from content script
 */
function listenForAnalysisResults() {
  chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'displayAnalysisResults') {
      displayResults(request.data);
    }
  });
}

/**
 * Display analysis results in popup
 */
function displayResults(result) {
  const idleSection = document.getElementById('idleSection');
  const statusSection = document.getElementById('statusSection');
  const statusBox = document.getElementById('statusBox');
  const detailsBox = document.getElementById('detailsBox');
  
  // Hide idle, show results
  idleSection.classList.add('hidden');
  statusSection.classList.remove('hidden');
  
  // Set status
  const isPhishing = result.is_phishing;
  statusBox.className = `status-box ${isPhishing ? 'phishing' : 'legitimate'}`;
  statusBox.innerHTML = `
    <p>${isPhishing ? '⚠️ PHISHING DETECTED' : '✅ LEGITIMATE'}</p>
  `;
  
  // Display details
  detailsBox.innerHTML = `
    <div class="detail-item">
      <label>ML Confidence:</label>
      <span class="value">${(result.ml_probability * 100).toFixed(1)}%</span>
    </div>
    <div class="detail-item">
      <label>Rule Score:</label>
      <span class="value">${(result.rule_score * 100).toFixed(1)}%</span>
    </div>
    <div class="detail-item">
      <label>Combined Score:</label>
      <span class="value">${(result.combined_score * 100).toFixed(1)}%</span>
    </div>
    ${result.warnings && result.warnings.length > 0 ? `
      <div class="detail-item" style="flex-direction: column; border-bottom: 1px solid #e5e7eb;">
        <label style="margin-bottom: 6px;">Detected Issues:</label>
        <ul style="margin: 0; padding-left: 16px;">
          ${result.warnings.map(w => `<li style="font-size: 12px;">${w}</li>`).join('')}
        </ul>
      </div>
    ` : ''}
  `;
  
  // Update statistics
  loadStatistics();
}

// Listen for messages from content script
chrome.tabs.query({}, (tabs) => {
  tabs.forEach(tab => {
    chrome.tabs.onUpdated.addListener((tabId, changeInfo, tabObj) => {
      if (changeInfo.status === 'complete') {
        // Inject content script when page loads
        if (tabObj.url.includes('mail.google.com')) {
          chrome.scripting.executeScript({
            target: { tabId },
            files: ['gmail_extension_content.js']
          });
        }
      }
    });
  });
});
