// ======================================
// CYBERSHIELD - MAIN JAVASCRIPT
// ======================================

let soundEnabled = true;
let kannada = false;

// Sound effects
function beep() {
  if (!soundEnabled) return;

  try {
    const audio = new AudioContext();
    const oscillator = audio.createOscillator();
    const gain = audio.createGain();

    oscillator.connect(gain);
    gain.connect(audio.destination);

    oscillator.frequency.value = 600;
    gain.gain.value = 0.04;

    oscillator.start();
    oscillator.stop(audio.currentTime + 0.12);
  } catch (e) {}
}

document.getElementById("soundBtn").onclick = function () {
  soundEnabled = !soundEnabled;
  this.textContent = soundEnabled
    ? "🔊 Sound ON" : "🔇 Sound OFF";
  beep();
};

// Typing animation
const typingText = "Detect phishing. Identify threats. Stay protected.";
let letter = 0;

function typeText() {
  if (letter < typingText.length) {
    document.getElementById("typing").textContent +=
      typingText.charAt(letter);
    letter++;
    setTimeout(typeText, 45);
  }
}
document.getElementById("typing").textContent = "";
typeText();

// ======================================
// THREAT DETECTION ENGINE
// ======================================

function analyseURL(input) {

  let url;

  try {
    let value = input.trim();

    if (!/^https?:\/\//i.test(value)) {
      value = "https://" + value;
    }

    url = new URL(value);

    if (!["http:", "https:"].includes(url.protocol)) {
      throw new Error("Unsupported URL protocol");
    }
  } catch (error) {
    throw new Error("Invalid website URL");
  }

  const host = url.hostname.toLowerCase();
  const fullURL = url.href.toLowerCase();

  let risk = 0;
  let reasons = [];

  function flag(points, message) {
    risk += points;
    reasons.push(message);
  }

  // 1. HTTP instead of HTTPS
  if (url.protocol === "http:") {
    flag(15, "Website does not use HTTPS.");
  }

  // 2. Suspicious words
  const keywords = [
    "login", "verify", "password", "bank",
    "wallet", "otp", "free", "prize",
    "claim", "urgent", "reward", "payment",
    "account", "signin"
  ];

  keywords.forEach(word => {
    if (fullURL.includes(word)) {
      flag(8, "Suspicious keyword detected: " + word);
    }
  });

  // 3. IP address instead of domain name
  const ipv4 =
    /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

  const isIP = ipv4.test(host);

  if (isIP) {
    flag(30, "Website uses an IP address instead of a domain name.");
  }

  // 4. @ symbol
  if (url.href.includes("@")) {
    flag(25, "The URL contains an @ symbol.");
  }

  // 5. Excessive hyphens
  if ((host.match(/-/g) || []).length >= 2) {
    flag(12, "Domain contains multiple hyphens.");
  }

  // 6. Excessive subdomains
  if (host.split(".").length >= 5) {
    flag(15, "Domain contains many subdomains.");
  }

  // 7. Suspicious URL length
  if (url.href.length > 100) {
    flag(10, "Unusually long URL.");
  }

  // 8. URL shorteners
  const shorteners = [
    "bit.ly", "tinyurl.com", "t.co",
    "shorturl.at", "is.gd"
  ];

  if (shorteners.some(s => host === s || host.endsWith("." + s))) {
    flag(15, "URL uses a link-shortening service.");
  }

  // 9. Internationalized domain name
  if (host.includes("xn--")) {
    flag(20, "Internationalized domain encoding detected. Check for lookalike characters.");
  }

  // 10. Suspicious port
  if (url.port && !["80", "443"].includes(url.port)) {
    flag(10, "Website uses an unusual port.");
  }

  // 11. Brand-like spelling patterns
  if (/[0-9]/.test(host)) {
    flag(8, "Numbers appear in the domain name. Check for lookalike spelling.");
  }

  risk = Math.min(risk, 95);

  let category;

  if (risk >= 50) {
    category = "HIGH RISK";
  } else if (risk >= 25) {
    category = "MEDIUM RISK";
  } else {
    category = "LOW DETECTED RISK";
  }

  return {
    url: url.href,
    host,
    isIP,
    risk,
    safe: 100 - risk,
    category,
    reasons
  };
}

// ======================================
// DISPLAY WEBSITE INFORMATION
// ======================================

function displayResult(data) {

  document.getElementById("result").classList.remove("hidden");

  document.getElementById("threatScore").textContent =
    data.risk + "%";

  document.getElementById("threatValue").textContent =
    data.risk + "%";

  document.getElementById("safeValue").textContent =
    data.safe + "%";

  document.getElementById("riskLabel").textContent =
    data.category;

  document.getElementById("threatBar").style.width =
    data.risk + "%";

  const details = document.getElementById("details");

  details.innerHTML = "";

  if (data.reasons.length === 0) {
    details.textContent =
      "No suspicious patterns were detected by the basic scanner.";
  } else {
    data.reasons.forEach(reason => {
      const p = document.createElement("p");
      p.textContent = "⚠ " + reason;
      details.appendChild(p);
    });
  }

  const info = document.getElementById("websiteInfo");

  info.innerHTML = "";

  const rows = [
    ["Website", data.host],
    ["IP address detected", data.isIP ? "Yes" : "No"],
    ["Protocol", new URL(data.url).protocol],
    ["Complete URL", data.url]
  ];

  rows.forEach(([label, value]) => {
    const p = document.createElement("p");
    const strong = document.createElement("strong");
    strong.textContent = label + ": ";
    p.appendChild(strong);
    p.appendChild(document.createTextNode(value));
    info.appendChild(p);
  });

  // Highlight suspicious portions safely
  const highlighted = document.createElement("p");
  highlighted.textContent = "Domain characters: ";

  const host = data.host;
  const suspicious = /xn--|[0-9]|-/i;
  const span = document.createElement("span");
  span.textContent = host;
  span.style.color = suspicious.test(host)
    ? "#ff526e" : "#29d7ff";

  highlighted.appendChild(span);
  info.appendChild(highlighted);

  saveHistory(data);
}

// ======================================
// SCAN BUTTON
// ======================================

async function scanURL(value) {

  const card = document.querySelector(".scan-card");
  const status = document.getElementById("scanStatus");

  if (!value.trim()) {
    status.textContent = "Please enter a URL or upload an image.";
    return;
  }

  card.classList.add("scanning");
  status.textContent = "Analysing URL patterns...";

  document.getElementById("result").classList.add("hidden");

  // Small animation delay
  await new Promise(resolve => setTimeout(resolve, 1000));

  try {
    const result = analyseURL(value);
    displayResult(result);

    status.textContent = "Analysis completed.";
    beep();

  } catch (error) {
    status.textContent = error.message;
  }

  card.classList.remove("scanning");
}

document.getElementById("scanBtn").onclick = async function () {

  const value = document.getElementById("urlInput").value;

  if (value.trim()) {
    await scanURL(value);
  } else {
    await scanImage();
  }
};

// ======================================
// IMAGE / QR / SCREENSHOT SCANNER
// ======================================

async function scanImage() {

  const file = document.getElementById("imageInput").files[0];
  const status = document.getElementById("scanStatus");

  if (!file) {
    status.textContent = "Please select an image.";
    return;
  }

  if (!file.type.startsWith("image/")) {
    status.textContent = "Please upload a valid image.";
    return;
  }

  status.textContent = "Checking QR code and screenshot...";

  const image = new Image();
  const imageURL = URL.createObjectURL(file);

  image.onload = async function () {

    try {
      const canvas = document.createElement("canvas");
      const context = canvas.getContext("2d");

      canvas.width = image.naturalWidth;
      canvas.height = image.naturalHeight;

      context.drawImage(image, 0, 0);

      let extractedText = "";

      // QR code detection
      const imageData = context.getImageData(
        0, 0, canvas.width, canvas.height
      );

      if (typeof jsQR === "function") {
        const qr = jsQR(
          imageData.data,
          imageData.width,
          imageData.height
        );

        if (qr && qr.data) {
          extractedText = qr.data;
          status.textContent = "QR code detected!";
        }
      }

      // OCR for screenshots if QR not detected
      if (!extractedText) {

        status.textContent = "Reading screenshot text...";

        if (!window.Tesseract) {
          throw new Error("OCR library could not load.");
        }

        const result = await Tesseract.recognize(
          canvas,
          "eng"
        );

        const text = result.data.text;

        const matches = text.match(
          /(?:https?:\/\/|www\.)[^\s<>"']+|(?:[a-zA-Z0-9-]+\.)+(?:com|in|org|net|edu|gov)(?:\/[^\s<>"']*)?/gi
        );

        if (matches && matches.length) {
          extractedText = matches[0].replace(/[.,;)]$/, "");
        }
      }

      URL.revokeObjectURL(imageURL);

      if (extractedText) {
        document.getElementById("urlInput").value =
          extractedText;

        await scanURL(extractedText);
      } else {
        status.textContent =
          "No QR destination or recognizable URL found. Please check the image.";
      }

    } catch (error) {
      status.textContent = "Image analysis failed: " + error.message;
      URL.revokeObjectURL(imageURL);
    }
  };

  image.onerror = function () {
    status.textContent = "Could not read this image.";
    URL.revokeObjectURL(imageURL);
  };

  image.src = imageURL;
}

// ======================================
// SCAN HISTORY
// ======================================

function saveHistory(data) {

  let history = JSON.parse(
    localStorage.getItem("cyberHistory") || "[]"
  );

  history.unshift({
    url: data.url,
    risk: data.risk,
    date: new Date().toLocaleString()
  });

  history = history.slice(0, 30);

  localStorage.setItem(
    "cyberHistory",
    JSON.stringify(history)
  );

  showHistory();
}

function showHistory() {

  const history = JSON.parse(
    localStorage.getItem("cyberHistory") || "[]"
  );

  const list = document.getElementById("historyList");

  list.innerHTML = "";

  if (!history.length) {
    list.textContent = "No scans available yet.";
    return;
  }

  history.forEach(item => {

    const div = document.createElement("div");
    div.className = "history-item";

    const url = document.createElement("p");
    url.textContent = "🌐 " + item.url;

    const risk = document.createElement("p");
    risk.textContent = "Threat: " + item.risk + "%";

    const date = document.createElement("small");
    date.textContent = item.date;

    div.append(url, risk, date);
    list.appendChild(div);
  });
}

document.getElementById("clearHistory").onclick = function () {
  localStorage.removeItem("cyberHistory");
  showHistory();
};

showHistory();

// ======================================
// KANNADA TRANSLATION
// ======================================

const translations = {
  "⚡ Smart Threat Scanner": "⚡ ಸ್ಮಾರ್ಟ್ ಅಪಾಯ ಸ್ಕ್ಯಾನರ್",
  "Enter Website URL": "ವೆಬ್‌ಸೈಟ್ ಲಿಂಕ್ ನಮೂದಿಸಿ",
  "🔍 ANALYSE THREAT": "🔍 ಅಪಾಯವನ್ನು ಪರಿಶೀಲಿಸಿ",
  "📋 Scan History": "📋 ಸ್ಕ್ಯಾನ್ ಇತಿಹಾಸ",
  "📖 CyberShield User Manual": "📖 ಸೈಬರ್‌ಶೀಲ್ಡ್ ಬಳಕೆದಾರರ ಕೈಪಿಡಿ",
  "🛡 Cyber Safety Centre": "🛡 ಸೈಬರ್ ಸುರಕ್ಷತಾ ಕೇಂದ್ರ",
  "🌐 Website Information": "🌐 ವೆಬ್‌ಸೈಟ್ ಮಾಹಿತಿ",
  "🔎 Suspicious Elements": "🔎 ಅನುಮಾನಾಸ್ಪದ ಅಂಶಗಳು"
};

document.getElementById("languageBtn").onclick = function () {

  kannada = !kannada;

  this.textContent = kannada ? "English" : "ಕನ್ನಡ";

  document.querySelectorAll("h2").forEach(element => {

    if (!element.dataset.english) {
      element.dataset.english = element.textContent;
    }

    element.textContent = kannada
      ? translations[element.dataset.english] ||
        element.dataset.english
      : element.dataset.english;
  });

  document.querySelectorAll("label").forEach(element => {

    if (!element.dataset.english) {
      element.dataset.english = element.textContent;
    }

    element.textContent = kannada
      ? translations[element.dataset.english] ||
        element.dataset.english
      : element.dataset.english;
  });

  document.getElementById("scanBtn").textContent =
    kannada ? "🔍 ಅಪಾಯವನ್ನು ಪರಿಶೀಲಿಸಿ" : "🔍 ANALYSE THREAT";
};

// ======================================
// BASIC CYBERSECURITY ASSISTANT
// ======================================

document.getElementById("askBtn").onclick = function () {

  const question = document.getElementById("question")
    .value.toLowerCase();

  const answer = document.getElementById("answer");

  let response =
    "Stay alert. Never share passwords, OTPs or banking PINs.";

  if (question.includes("phishing")) {
    response =
      "Phishing is a scam where attackers use fake messages or websites to trick people into revealing personal information.";
  }
  else if (question.includes("otp")) {
    response =
      "Never share your OTP with anyone. Genuine bank staff will not ask you to disclose it.";
  }
  else if (question.includes("qr")) {
    response =
      "Check the destination of a QR code before opening it. A QR code used for receiving money should not require you to enter your banking PIN.";
  }
  else if (question.includes("fraud") ||
           question.includes("scam") ||
           question.includes("money")) {
    response =
      "If you experience financial cyber fraud in India, contact 1930 immediately and report it at cybercrime.gov.in. Also contact your bank.";
  }
  else if (question.includes("password")) {
    response =
      "Use unique passwords, a password manager and two-factor authentication. Never enter your password on an unverified website.";
  }
  else if (question.includes("safe")) {
    response =
      "Check the complete domain, avoid unexpected links and independently verify the website. No basic scanner can guarantee safety.";
  }

  answer.textContent = response;
};