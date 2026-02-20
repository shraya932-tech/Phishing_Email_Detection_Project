-- Apple Mail Plugin for Phishing Detection
-- Save as: ~/Library/Mail Scripts/Analyze for Phishing.scpt
-- Usage: Open Mail.app, select an email, then Scripts > Analyze for Phishing

property API_URL : "http://127.0.0.1:5000/api/analyze-email"

on run
    tell application "Mail"
        activate
        
        -- Get selected messages
        set selectedMessages to selection
        
        if (count of selectedMessages) is 0 then
            display alert "Please select an email to analyze"
            return
        end if
        
        -- Analyze first selected message
        set selectedMessage to item 1 of selectedMessages
        analyzeMessage(selectedMessage)
    end tell
end run

on analyzeMessage(msg)
    tell application "Mail"
        set senderName to sender of msg
        set subject to subject of msg
        set messageContent to content of msg
        
        -- Combine content for analysis
        set emailText to subject & " " & senderName & " " & messageContent
        
        -- Show analyzing status
        display notification "Analyzing email..." with title "Phishing Detector" subtitle "Please wait..."
        
        -- Call backend API
        set result to callAPI(senderName, subject, emailText)
        
        -- Display results
        displayResults(msg, result)
    end tell
end analyzeMessage

on callAPI(senderName, subject, emailText)
    -- Create JSON payload
    set jsonPayload to createJSONPayload(senderName, subject, emailText)
    
    -- Make HTTP POST request using curl
    set curlCommand to "curl -X POST '" & API_URL & "' " & _
        "-H 'Content-Type: application/json' " & _
        "-d '" & jsonPayload & "' " & _
        "--max-time 5 " & _
        "2>/dev/null"
    
    try
        set response to do shell script curlCommand
        return response
    on error errMsg
        return "{\"status\": \"error\", \"message\": \"" & errMsg & "\"}"
    end try
end callAPI

on createJSONPayload(senderName, subject, emailText)
    -- Create JSON manually (AppleScript doesn't have JSON library)
    set jsonPayload to "{" & _
        "\"from\": \"" & escapeJSON(senderName) & "\", " & _
        "\"subject\": \"" & escapeJSON(subject) & "\", " & _
        "\"body\": \"" & escapeJSON(emailText) & "\"" & _
        "}"
    return jsonPayload
end createJSONPayload

on escapeJSON(str)
    -- Escape special characters for JSON
    set str to replaceText(str, "\"", "\\\"")
    set str to replaceText(str, "\n", "\\n")
    set str to replaceText(str, "\r", "\\r")
    set str to replaceText(str, "\t", "\\t")
    return str
end escapeJSON

on replaceText(str, oldChar, newChar)
    set AppleScript's text item delimiters to oldChar
    set textItems to every text item of str
    set AppleScript's text item delimiters to newChar
    set str to textItems as string
    set AppleScript's text item delimiters to ""
    return str
end replaceText

on displayResults(msg, apiResponse)
    tell application "Mail"
        try
            -- Parse result (simplified - in production would use JSON parser)
            if apiResponse contains "\"is_phishing\": true" then
                set isPhishing to true
            else
                set isPhishing to false
            end if
            
            -- Extract confidence score
            if apiResponse contains "\"combined_score\":" then
                set scoreStart to offset of "\"combined_score\":" in apiResponse
                set scoreText to text (scoreStart + 17) thru (scoreStart + 21) of apiResponse
            else
                set scoreText to "0.50"
            end if
            
            -- Build result message
            set resultTitle to "Phishing Detection Analysis"
            if isPhishing then
                set resultMessage to "⚠️ PHISHING DETECTED" & return & return & _
                    "Risk Score: " & scoreText & return & return & _
                    "WARNING: This email shows signs of phishing!" & return & return & _
                    "RECOMMENDATIONS:" & return & _
                    "• Do NOT click any links" & return & _
                    "• Do NOT download attachments" & return & _
                    "• Do NOT reply with personal information" & return & _
                    "• Report to your IT team"
                display alert resultTitle message resultMessage as warning
            else
                set resultMessage to "✅ LEGITIMATE EMAIL" & return & return & _
                    "Risk Score: " & scoreText & return & return & _
                    "This email appears to be legitimate."
                display alert resultTitle message resultMessage as informational
            end if
            
        on error errMsg
            display alert "Error" message "Failed to display results: " & errMsg
        end try
    end tell
end displayResults
