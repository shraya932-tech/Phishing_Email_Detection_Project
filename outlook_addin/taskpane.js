/* Outlook Taskpane JS - uses Office.js */
Office.onReady(() => {
    document.getElementById('scanBtn').addEventListener('click', scanEmail);
    // Auto-scan email when taskpane loads
    scanEmail();
});

function setStatus(risk, confidence, warnings){
    const riskEl = document.getElementById('risk');
    const confEl = document.getElementById('confidence');
    const banner = document.getElementById('banner');
    const warningsEl = document.getElementById('warnings');

    riskEl.textContent = risk || 'Unknown';
    confEl.textContent = (Math.round((confidence||0)*100)) + '%';
    warningsEl.textContent = '';
    if(Array.isArray(warnings) && warnings.length){
        warnings.forEach(w=>{ const d = document.createElement('div'); d.textContent = w; warningsEl.appendChild(d); });
    }

    banner.className = 'banner';
    if(risk === 'Low' || risk === 'LEGITIMATE') banner.classList.add('risk-low');
    else if(risk === 'Medium') banner.classList.add('risk-medium');
    else if(risk === 'High') banner.classList.add('risk-high');
    else if(risk === 'Critical') banner.classList.add('risk-critical');
    else banner.classList.add('risk-medium');
    banner.textContent = (risk === 'LEGITIMATE' || risk === 'Low') ? 'No obvious phishing detected' : 'Warning: Possible phishing detected';
}

function showSpinner(on){
    const s = document.getElementById('spinner');
    const btn = document.getElementById('scanBtn');
    if(on){ s.classList.remove('hidden'); btn.disabled = true; }
    else { s.classList.add('hidden'); btn.disabled = false; }
}

function scanEmail(){
    showSpinner(true);
    const item = Office.context.mailbox.item;
    // Gather subject and sender
    const subject = item.subject || '';
    let from = '';
    try{ from = item.from && item.from.emailAddress ? item.from.emailAddress : (item.from && item.from.displayName ? item.from.displayName : ''); }catch(e){}
    // Get body asynchronously
    item.body.getAsync("text", {coercionType: Office.CoercionType.Text}, function(result){
        let bodyText = '';
        if(result.status === Office.AsyncResultStatus.Succeeded){
            bodyText = result.value || '';
        }
        const payload = { email: `${subject}\n${from}\n${bodyText}` };
        // Basic sanitization: trim
        payload.email = payload.email.substring(0, 180000);

        fetch('http://localhost:5000/api/predict', {
            method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(payload)
        }).then(r=>r.json()).then(resp=>{
            showSpinner(false);
            if(resp && resp.prediction){
                setStatus(resp.risk_level || (resp.prediction==='PHISHING'? 'High':'Low'), resp.confidence || 0, resp.warnings || []);
            } else if(resp && resp.error){
                setStatus('Unknown', 0, [resp.error]);
            } else {
                setStatus('Unknown', 0, ['No response from analysis service']);
            }
        }).catch(err=>{
            showSpinner(false);
            setStatus('Unknown', 0, ['Unable to connect to analysis service']);
        });
    });
}
