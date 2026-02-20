/*
Gmail Extension - Content Script
Injects phishing detection UI into Gmail
*/

// Inject detection button into email view
function injectAnalysisButton() {
  // Look for Gmail's compose/read area
  const emailContainer = document.querySelector('[data-thread-id]');
  
  if (emailContainer) {
    // Create analysis button
    const button = document.createElement('button');
    button.id = 'phishing-detector-btn';
    button.textContent = '🔍 Analyze for Phishing';
    button.className = 'phishing-detector-button';
    button.style.cssText = `
      background-color: #1f2937;
      color: white;
      padding: 8px 16px;
      border-radius: 4px;
      border: none;
      cursor: pointer;
      margin: 8px;
      font-weight: 500;
    `;
    
    // Add click handler
    button.addEventListener('click', analyzeCurrentEmail);
    
    // Insert button into Gmail UI
    const toolbar = document.querySelector('[role="toolbar"]');
    if (toolbar) {
      toolbar.appendChild(button);
    }
  }
}

/**
 * Extract current email content
 */
function extractEmailContent() {
  try {
    // Gmail selectors (may vary with updates)
    const subjectElement = document.querySelector('h2[data-subject-id]');
    const fromElement = document.querySelector('[email]');
    const bodyElement = document.querySelector('[data-email-body]') || 
                       document.querySelector('[role="article"]');
    
    return {
      subject: subjectElement ? subjectElement.textContent : 'Unknown',
      from: fromElement ? fromElement.getAttribute('email') : 'Unknown',
      body: bodyElement ? bodyElement.innerText : 'No body content',
      html: bodyElement ? bodyElement.innerHTML : '',
    };
  } catch (error) {
    console.error("Error extracting email:", error);
    return null;
  }
}

/**
 * Analyze current email for phishing
 */
async function analyzeCurrentEmail() {
  try {
    // Extract content
    const emailContent = extractEmailContent();
    
    if (!emailContent) {
      showNotification('Could not extract email content', 'error');
      return;
    }
    
    // Show loading state
    showNotification('Analyzing email...', 'loading');
    
    // Send to API
    const response = await fetch('http://127.0.0.1:5000/api/analyze-email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        subject: emailContent.subject,
        from: emailContent.from,
        body: emailContent.body,
        html: emailContent.html
      })
    });
    
    if (!response.ok) {
      throw new Error('Analysis failed');
    }
    
    const result = await response.json();
    
    // Display results
    displayAnalysisPanel(result);
    
  } catch (error) {
    console.error("Analysis error:", error);
    showNotification('Failed to analyze email', 'error');
  }
}

/**
 * Display analysis results in Gmail
 */
function displayAnalysisPanel(result) {
  // Create analysis panel
  const panel = document.createElement('div');
  panel.className = 'phishing-analysis-panel';
  panel.innerHTML = `
    <div class="analysis-header ${result.is_phishing ? 'phishing' : 'legitimate'}">
      <h3>${result.is_phishing ? '⚠️ PHISHING DETECTED' : '✅ LEGITIMATE'}</h3>
      <button class="close-btn" onclick="this.parentElement.parentElement.remove()">×</button>
    </div>
    
    <div class="analysis-metrics">
      <div class="metric">
        <label>ML Confidence:</label>
        <span>${result.ml_probability}</span>
      </div>
      <div class="metric">
        <label>Rule Score:</label>
        <span>${result.rule_score}</span>
      </div>
      <div class="metric">
        <label>Combined:</label>
        <span>${result.combined_score}</span>
      </div>
    </div>
    
    ${result.warnings ? `
      <div class="analysis-warnings">
        <h4>Detected Issues:</h4>
        <ul>
          ${result.warnings.map(w => `<li>⚠️ ${w}</li>`).join('')}
        </ul>
      </div>
    ` : ''}
    
    ${result.is_phishing ? `
      <div class="analysis-warning-box">
        <p><strong>Warning:</strong> This email shows signs of phishing.</p>
        <ul>
          <li>Do NOT click links</li>
          <li>Do NOT download attachments</li>
          <li>Do NOT reply with personal info</li>
        </ul>
      </div>
    ` : ''}
  `;
  
  panel.style.cssText = `
    position: fixed;
    top: 20px;
    right: 20px;
    background: white;
    border: 2px solid ${result.is_phishing ? '#dc3545' : '#28a745'};
    border-radius: 8px;
    padding: 16px;
    max-width: 400px;
    box-shadow: 0 4px 12px rgba(0,0,0,0.15);
    z-index: 10000;
    font-family: Arial, sans-serif;
  `;
  
  document.body.appendChild(panel);
  
  // Auto-close after 15 seconds
  setTimeout(() => {
    if (panel.parentElement) {
      panel.remove();
    }
  }, 15000);
}

/**
 * Show notification
 */
function showNotification(message, type = 'info') {
  const notification = document.createElement('div');
  notification.className = `notification ${type}`;
  notification.textContent = message;
  notification.style.cssText = `
    position: fixed;
    top: 20px;
    right: 20px;
    padding: 12px 20px;
    background: ${type === 'error' ? '#dc3545' : '#28a745'};
    color: white;
    border-radius: 4px;
    z-index: 10001;
    font-family: Arial, sans-serif;
  `;
  
  document.body.appendChild(notification);
  
  setTimeout(() => notification.remove(), 3000);
}

// Inject button when Gmail loads
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', injectAnalysisButton);
} else {
  injectAnalysisButton();
}

// Re-inject button when Gmail updates (SPA navigation)
const observer = new MutationObserver(injectAnalysisButton);
observer.observe(document.body, { childList: true, subtree: true });
