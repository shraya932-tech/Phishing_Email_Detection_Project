/*
Outlook Add-in JavaScript
Analyzes emails for phishing in real-time
*/

Office.onReady((info) => {
  if (info.host === Office.HostType.Outlook) {
    console.log("Phishing Detector Add-in loaded");
  }
});

/**
 * Analyze current message for phishing
 */
async function analyzeCurrentMessage() {
  try {
    // Get the current email item
    const item = Office.context.mailbox.item;
    
    // Extract email content
    const emailData = {
      subject: item.subject,
      from: item.from.emailAddress,
      to: item.to ? item.to[0].emailAddress : '',
      body: item.body.getAsync(Office.CoercionType.Text, (result) => {
        return result.value;
      }),
      receivedTime: item.dateTimeReceived,
      hasAttachments: item.hasAttachments,
      attachmentCount: item.attachmentCount,
    };
    
    // Get body content
    item.body.getAsync(Office.CoercionType.Text, async (result) => {
      if (result.status === Office.AsyncResultStatus.Succeeded) {
        emailData.body = result.value;
        
        // Send to detection API
        const analysisResult = await analyzeEmailWithServer(emailData);
        
        // Display results
        displayAnalysisResults(analysisResult);
      }
    });
    
  } catch (error) {
    console.error("Error analyzing message:", error);
    showError("Failed to analyze email");
  }
}

/**
 * Send email to server for analysis
 */
async function analyzeEmailWithServer(emailData) {
  try {
    const response = await fetch('http://127.0.0.1:5000/api/analyze-email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        subject: emailData.subject,
        from: emailData.from,
        body: emailData.body,
        has_attachments: emailData.hasAttachments,
        attachment_count: emailData.attachmentCount,
      })
    });
    
    if (!response.ok) {
      throw new Error(`Server error: ${response.statusText}`);
    }
    
    return await response.json();
  } catch (error) {
    console.error("API Error:", error);
    throw error;
  }
}

/**
 * Display analysis results in taskpane
 */
function displayAnalysisResults(result) {
  const html = `
    <div class="analysis-container">
      <h2>Phishing Analysis Results</h2>
      
      <div class="result-box ${result.is_phishing ? 'phishing' : 'legitimate'}">
        <h3>${result.is_phishing ? '⚠️ PHISHING DETECTED' : '✅ LEGITIMATE EMAIL'}</h3>
        <p class="confidence">Confidence: ${result.confidence}</p>
      </div>
      
      <div class="metrics">
        <h4>Detection Metrics</h4>
        <div class="metric">
          <label>ML Model Confidence:</label>
          <span>${result.ml_probability}</span>
        </div>
        <div class="metric">
          <label>Rule-Based Score:</label>
          <span>${result.rule_score}</span>
        </div>
        <div class="metric">
          <label>Combined Score:</label>
          <span>${result.combined_score}</span>
        </div>
      </div>
      
      ${result.warnings ? `
        <div class="warnings">
          <h4>Detected Issues:</h4>
          <ul>
            ${result.warnings.map(w => `<li>⚠️ ${w}</li>`).join('')}
          </ul>
        </div>
      ` : ''}
      
      <div class="recommendations">
        <h4>Recommendations</h4>
        ${result.is_phishing ? `
          <ul>
            <li>Do NOT click any links in this email</li>
            <li>Do NOT download attachments</li>
            <li>Do NOT provide personal information</li>
            <li>Consider reporting to your IT department</li>
            <li>Mark as spam/phishing in Outlook</li>
          </ul>
        ` : `
          <p>This email appears to be legitimate.</p>
        `}
      </div>
    </div>
  `;
  
  // Display in task pane
  const body = document.querySelector('body');
  body.innerHTML = html;
}

/**
 * Show error message
 */
function showError(message) {
  const html = `
    <div class="error-container">
      <h2>Error</h2>
      <p>${message}</p>
      <p>Please try again or contact support.</p>
    </div>
  `;
  
  const body = document.querySelector('body');
  body.innerHTML = html;
}

/**
 * Background monitoring (optional)
 * Automatically flag suspicious emails
 */
async function monitorIncomingEmails() {
  try {
    // This would require mailbox permissions
    const mailbox = Office.context.mailbox;
    
    // Monitor for new emails (requires appropriate permissions)
    mailbox.onReady(() => {
      console.log("Monitoring for incoming emails");
    });
  } catch (error) {
    console.log("Background monitoring not available:", error);
  }
}

/**
 * Export detected phishing emails
 */
async function exportPhishingLog() {
  try {
    const response = await fetch('http://127.0.0.1:5000/api/phishing-log');
    const data = await response.json();
    
    // Convert to CSV
    const csv = convertToCSV(data);
    
    // Trigger download
    downloadCSV(csv, 'phishing_log.csv');
  } catch (error) {
    console.error("Error exporting log:", error);
  }
}

/**
 * Convert JSON to CSV
 */
function convertToCSV(data) {
  const headers = ['Timestamp', 'From', 'Subject', 'Risk Level', 'Confidence'];
  const rows = data.map(item => [
    item.timestamp,
    item.from,
    item.subject,
    item.risk_level,
    item.confidence
  ]);
  
  let csv = headers.join(',') + '\n';
  rows.forEach(row => {
    csv += row.map(cell => `"${cell}"`).join(',') + '\n';
  });
  
  return csv;
}

/**
 * Trigger CSV download
 */
function downloadCSV(csv, filename) {
  const blob = new Blob([csv], { type: 'text/csv' });
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  window.URL.revokeObjectURL(url);
}
