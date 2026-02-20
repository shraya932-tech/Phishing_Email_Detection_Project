<!--
Apple Mail Plugin - Main Script
For macOS Mail.app integration
-->

<script>
  /*
   * Apple Mail Plugin for Phishing Detection
   * Integrates with Mail.app on macOS
   * 
   * Installation:
   * 1. Save this as an AppleScript application
   * 2. Place in: ~/Library/Mail Scripts/
   * 3. Restart Mail.app
   * 4. Access via Mail menu > Scripts
   */
  
  // Configuration
  const API_URL = 'http://127.0.0.1:5000/api/analyze-email';
  const TIMEOUT_MS = 5000;
  
  /**
   * Main handler for Mail message analysis
   */
  function analyzeCurrentMessage() {
    try {
      // Get the selected message in Mail
      const message = getSelectedMessage();
      
      if (!message) {
        showAlert('Please select an email to analyze');
        return;
      }
      
      // Extract email content
      const emailData = extractEmailData(message);
      
      // Send to analysis backend
      analyzeEmail(emailData);
      
    } catch (error) {
      showAlert('Error: ' + error.message);
    }
  }
  
  /**
   * Get selected message from Mail.app
   */
  function getSelectedMessage() {
    // This would be implemented using AppleScript or Mail plugin SDK
    // For now, return a sample message structure
    
    // In real implementation, use:
    // tell application "Mail"
    //   set selectedMessages to selection
    //   return first item of selectedMessages
    // end tell
    
    return {
      subject: document.getElementById('subject')?.value || 'Test',
      sender: document.getElementById('from')?.value || 'test@example.com',
      body: document.getElementById('body')?.innerText || 'Test body'
    };
  }
  
  /**
   * Extract email data from message
   */
  function extractEmailData(message) {
    return {
      subject: message.subject || '',
      from: message.sender || '',
      body: message.body || '',
      date: message.date || new Date().toISOString(),
      to: message.recipients || ''
    };
  }
  
  /**
   * Send email to backend for analysis
   */
  function analyzeEmail(emailData) {
    // Show status message
    console.log('Analyzing email from: ' + emailData.from);
    
    // Create fetch request
    const options = {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        subject: emailData.subject,
        from: emailData.from,
        body: emailData.body
      })
    };
    
    // Fetch with timeout
    Promise.race([
      fetch(API_URL, options),
      new Promise((_, reject) =>
        setTimeout(() => reject(new Error('Request timeout')), TIMEOUT_MS)
      )
    ])
    .then(response => {
      if (!response.ok) throw new Error('Analysis failed');
      return response.json();
    })
    .then(result => {
      // Display results
      displayAnalysisResults(emailData, result);
    })
    .catch(error => {
      showAlert('Error: ' + error.message + '\n\nMake sure Flask server is running at ' + API_URL);
    });
  }
  
  /**
   * Display analysis results
   */
  function displayAnalysisResults(emailData, result) {
    let message = '';
    
    // Header
    message += 'PHISHING DETECTION ANALYSIS\n';
    message += '============================\n\n';
    
    // Email info
    message += 'From: ' + emailData.from + '\n';
    message += 'Subject: ' + emailData.subject + '\n';
    message += 'Time: ' + new Date().toLocaleTimeString() + '\n\n';
    
    // Results
    if (result.status === 'success') {
      const isPhishing = result.is_phishing;
      message += (isPhishing ? '⚠️ PHISHING DETECTED' : '✅ LEGITIMATE') + '\n\n';
      
      // Scores
      message += 'Analysis Scores:\n';
      message += '  ML Model: ' + (result.ml_probability * 100).toFixed(1) + '%\n';
      message += '  Rules: ' + (result.rule_score * 100).toFixed(1) + '%\n';
      message += '  Combined: ' + (result.combined_score * 100).toFixed(1) + '%\n\n';
      
      // Warnings
      if (result.warnings && result.warnings.length > 0) {
        message += 'Detected Issues:\n';
        result.warnings.forEach(warning => {
          message += '  • ' + warning + '\n';
        });
        message += '\n';
      }
      
      // Recommendations
      if (isPhishing) {
        message += 'RECOMMENDATIONS:\n';
        message += '  • Do NOT click any links\n';
        message += '  • Do NOT download attachments\n';
        message += '  • Do NOT reply with personal information\n';
        message += '  • Report to your IT team\n';
      }
    } else {
      message += '❌ Analysis Failed\n\n';
      message += 'Error: ' + result.message + '\n';
    }
    
    // Display in alert
    showAlert(message);
    
    // Optional: Log to system
    logAnalysis(emailData, result);
  }
  
  /**
   * Log analysis results
   */
  function logAnalysis(emailData, result) {
    const logEntry = {
      timestamp: new Date().toISOString(),
      from: emailData.from,
      subject: emailData.subject,
      result: result.is_phishing ? 'PHISHING' : 'LEGITIMATE',
      score: result.combined_score
    };
    
    // In real implementation, save to file or local storage
    console.log('Analysis logged:', logEntry);
  }
  
  /**
   * Show alert dialog
   */
  function showAlert(message) {
    // Use native alert
    if (typeof alert !== 'undefined') {
      alert(message);
    } else {
      console.log(message);
    }
  }
  
  // Export for use
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      analyzeCurrentMessage,
      analyzeEmail,
      displayAnalysisResults
    };
  }
</script>
