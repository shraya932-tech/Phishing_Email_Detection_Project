(() => {
    const senderInput = document.getElementById("sender");
    const subjectInput = document.getElementById("subject");
    const emailInput = document.getElementById("email-body");
    const voiceAlert = document.getElementById("voice-alert");
    const languageSelect = document.getElementById("plugin-language");
    const topAutoBanner = document.getElementById("auto-warning-banner");

    if (!senderInput || !subjectInput || !emailInput || !voiceAlert || !languageSelect) {
        return;
    }

    const riskBanner = document.getElementById("risk-banner");
    const riskIcon = document.getElementById("risk-icon");
    const riskLabel = document.getElementById("risk-label");
    const riskConfidence = document.getElementById("risk-confidence");
    const riskExplanation = document.getElementById("risk-explanation");
    const riskIndicator = document.getElementById("risk-indicator");
    const keywordsList = document.getElementById("keywords-list");

    const words = {
        en: {
            title: "Email Client Plugin Simulator",
            subtitle: "Scan messages in real time with in-app AI phishing analysis.",
            voice: "Voice alert on phishing",
            viewer: "Email Viewer",
            sender: "Sender",
            subject: "Subject",
            email: "Email Content",
            panel: "Risk Analysis",
            waiting: "Waiting for analysis",
            waitingExp: "Analysis starts automatically.",
            indicator: "Risk Indicator",
            keywords: "Suspicious Keywords",
            none: "None detected yet.",
            confidence: "Confidence",
            safe: "Safe",
            medium: "Medium Risk",
            high: "High Risk",
            phishingSpeech: "Warning! This email may be fraudulent."
        },
        es: {
            title: "Simulador de Plugin de Correo",
            subtitle: "Analiza mensajes en tiempo real con deteccion de phishing en la app.",
            voice: "Alerta por voz ante phishing",
            viewer: "Visor de correo",
            sender: "Remitente",
            subject: "Asunto",
            email: "Contenido del correo",
            panel: "Analisis de riesgo",
            waiting: "Esperando analisis",
            waitingExp: "El analisis inicia automaticamente.",
            indicator: "Indicador de riesgo",
            keywords: "Palabras sospechosas",
            none: "Aun no hay coincidencias.",
            confidence: "Confianza",
            safe: "Seguro",
            medium: "Riesgo medio",
            high: "Alto riesgo",
            phishingSpeech: "Advertencia. Este correo podria ser fraudulento."
        },
        fr: {
            title: "Simulateur de Plugin E-mail",
            subtitle: "Analyse en temps reel avec detection anti-phishing dans l application.",
            voice: "Alerte vocale si phishing",
            viewer: "Lecteur d e-mail",
            sender: "Expediteur",
            subject: "Objet",
            email: "Contenu de l e-mail",
            panel: "Analyse de risque",
            waiting: "En attente d analyse",
            waitingExp: "L analyse demarre automatiquement.",
            indicator: "Indicateur de risque",
            keywords: "Mots suspects",
            none: "Aucun mot detecte.",
            confidence: "Confiance",
            safe: "Securise",
            medium: "Risque moyen",
            high: "Risque eleve",
            phishingSpeech: "Alerte. Cet e-mail peut etre frauduleux."
        },
        de: {
            title: "E-Mail Plugin Simulation",
            subtitle: "Nachrichten in Echtzeit mit KI-Phishing-Erkennung analysieren.",
            voice: "Sprachwarnung bei Phishing",
            viewer: "E-Mail Ansicht",
            sender: "Absender",
            subject: "Betreff",
            email: "E-Mail Inhalt",
            panel: "Risikoanalyse",
            waiting: "Warte auf Analyse",
            waitingExp: "Analyse startet automatisch.",
            indicator: "Risikoindikator",
            keywords: "Verdaechtige Begriffe",
            none: "Noch keine Treffer.",
            confidence: "Konfidenz",
            safe: "Sicher",
            medium: "Mittleres Risiko",
            high: "Hohes Risiko",
            phishingSpeech: "Warnung. Diese E-Mail koennte betruegerisch sein."
        },
        hi: {
            title: "Email Plugin Simulation",
            subtitle: "App ke andar real-time phishing analysis.",
            voice: "Phishing par voice alert",
            viewer: "Email Viewer",
            sender: "Sender",
            subject: "Subject",
            email: "Email Content",
            panel: "Risk Analysis",
            waiting: "Analysis ka intezar hai",
            waitingExp: "Analysis automatic start hota hai.",
            indicator: "Risk Indicator",
            keywords: "Suspicious Keywords",
            none: "Abhi tak koi keyword nahi.",
            confidence: "Confidence",
            safe: "Safe",
            medium: "Medium Risk",
            high: "High Risk",
            phishingSpeech: "Warning! Yeh email fraudulent ho sakta hai."
        }
    };

    function getWord(key) {
        const code = languageSelect.value || "en";
        return (words[code] && words[code][key]) || words.en[key] || "";
    }

    function applyLanguage() {
        document.getElementById("plugin-title").textContent = getWord("title");
        document.getElementById("plugin-subtitle").textContent = getWord("subtitle");
        document.getElementById("voice-alert-label").textContent = getWord("voice");
        document.getElementById("email-viewer-title").textContent = getWord("viewer");
        document.getElementById("sender-label").textContent = getWord("sender");
        document.getElementById("subject-label").textContent = getWord("subject");
        document.getElementById("email-label").textContent = getWord("email");
        document.getElementById("risk-panel-title").textContent = getWord("panel");
        document.getElementById("score-label").textContent = getWord("indicator");
        document.getElementById("keywords-title").textContent = getWord("keywords");
    }

    function resetBanner() {
        riskBanner.className = "risk-banner risk-neutral";
        riskIcon.textContent = "i";
        riskLabel.textContent = getWord("waiting");
        riskConfidence.textContent = `${getWord("confidence")}: -`;
        riskExplanation.textContent = getWord("waitingExp");
        riskIndicator.textContent = "-";
        keywordsList.innerHTML = `<li>${getWord("none")}</li>`;
    }

    function setTopBanner(text, kind) {
        if (!topAutoBanner) {
            return;
        }
        topAutoBanner.className = `auto-warning-banner ${kind}`;
        topAutoBanner.textContent = text;
    }

    function speakWarning(text) {
        if (!voiceAlert.checked) {
            return;
        }
        if (!("speechSynthesis" in window)) {
            return;
        }
        window.speechSynthesis.cancel();
        const utterance = new SpeechSynthesisUtterance(text);
        utterance.rate = 1;
        utterance.pitch = 1;
        window.speechSynthesis.speak(utterance);
    }

    function renderKeywords(items) {
        if (!items || !items.length) {
            keywordsList.innerHTML = `<li>${getWord("none")}</li>`;
            return;
        }
        keywordsList.innerHTML = "";
        items.forEach((item) => {
            const li = document.createElement("li");
            li.textContent = item;
            keywordsList.appendChild(li);
        });
    }

    function setRiskState(prediction, confidencePercent, explanation) {
        if (prediction === "PHISHING") {
            riskBanner.className = "risk-banner risk-high";
            riskIcon.textContent = "!";
            riskLabel.textContent = getWord("high");
            setTopBanner("⚠️ Warning: This email may be phishing.", "auto-banner-high");
            speakWarning(getWord("phishingSpeech"));
            return;
        }
        if (confidencePercent >= 40) {
            riskBanner.className = "risk-banner risk-medium";
            riskIcon.textContent = "!";
            riskLabel.textContent = getWord("medium");
            setTopBanner("⚠️ Caution: This email needs review.", "auto-banner-medium");
            return;
        }
        riskBanner.className = "risk-banner risk-safe";
        riskIcon.textContent = "OK";
        riskLabel.textContent = getWord("safe");
        setTopBanner("✅ This email appears safe.", "auto-banner-safe");
    }

    async function analyzeEmail() {
        const combined = `${senderInput.value || ""} ${subjectInput.value || ""} ${emailInput.value || ""}`.trim();
        if (!combined) {
            resetBanner();
            setTopBanner("No email available for automatic scanning.", "auto-banner-medium");
            return;
        }

        setTopBanner("Scanning loaded email automatically...", "auto-banner-neutral");

        try {
            const response = await fetch("/api/predict", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({ email: combined })
            });
            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || "Analysis failed");
            }

            const confidencePercent = Math.round((Number(data.confidence) || 0) * 100);
            const prediction = data.prediction || "LEGITIMATE";
            const explanation = data.explanation || "No explanation available.";

            setRiskState(prediction, confidencePercent, explanation);
            riskConfidence.textContent = `${getWord("confidence")}: ${confidencePercent}%`;
            riskIndicator.textContent = `${data.risk_level || "Low"}`;
            riskExplanation.textContent = explanation;
            renderKeywords(data.suspicious_keywords || []);
        } catch (err) {
            riskBanner.className = "risk-banner risk-medium";
            riskIcon.textContent = "!";
            riskLabel.textContent = "Error";
            riskConfidence.textContent = `${getWord("confidence")}: -`;
            riskExplanation.textContent = err.message;
            riskIndicator.textContent = "-";
            keywordsList.innerHTML = "<li>Could not retrieve prediction.</li>";
            setTopBanner("Could not analyze email. Check backend connection.", "auto-banner-medium");
        }
    }

    languageSelect.addEventListener("change", () => {
        applyLanguage();
        analyzeEmail();
    });

    window.analyzeEmail = analyzeEmail;
    window.onload = function () {
        applyLanguage();
        resetBanner();
        analyzeEmail();
    };

    applyLanguage();
    resetBanner();
})();
