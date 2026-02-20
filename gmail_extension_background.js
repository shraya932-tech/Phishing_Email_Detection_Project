/*
Gmail Extension - Background Service Worker
Handles extension lifecycle and optional background monitoring
*/

// Initialize extension
chrome.runtime.onInstalled.addListener(() => {
  console.log('Phishing Detector Extension installed');
  
  // Set default settings
  chrome.storage.local.set({
    enabled: true,
    apiUrl: 'http://127.0.0.1:5000/api/analyze-email',
    autoAnalyze: false,
    language: 'en'
  });
});

// Listen for messages from content script or popup
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  console.log('Message received:', request);
  
  if (request.action === 'analyzeEmail') {
    handleEmailAnalysis(request.data, sendResponse);
    return true; // Keep channel open for async response
  }
  
  if (request.action === 'getSettings') {
    chrome.storage.local.get(['enabled', 'apiUrl', 'language'], (items) => {
      sendResponse(items);
    });
    return true;
  }
});

/**
 * Analyze email via backend API
 */
async function handleEmailAnalysis(emailData, sendResponse) {
  try {
    const settings = await new Promise((resolve) => {
      chrome.storage.local.get(['apiUrl'], resolve);
    });
    
    const response = await fetch(settings.apiUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(emailData)
    });
    
    const result = await response.json();
    sendResponse({ success: true, data: result });
    
    // Log results
    logAnalysis(emailData, result);
    
  } catch (error) {
    console.error('Analysis error:', error);
    sendResponse({ success: false, error: error.message });
  }
}

/**
 * Log analysis results for statistics
 */
function logAnalysis(emailData, result) {
  chrome.storage.local.get(['analysisLog'], (items) => {
    const log = items.analysisLog || [];
    
    log.push({
      timestamp: new Date().toISOString(),
      from: emailData.from,
      subject: emailData.subject,
      isPhishing: result.is_phishing,
      score: result.combined_score
    });
    
    // Keep last 100 entries
    if (log.length > 100) {
      log.shift();
    }
    
    chrome.storage.local.set({ analysisLog: log });
  });
}

// Optional: Monitor for new emails (if Gmail allows)
// This would require gmail.addOnMessageModifiedListener() or similar
