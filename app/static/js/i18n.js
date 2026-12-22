const TRANSLATIONS = {
  en: {
    brand: "NagarMitra Civic Portal",
    hero_title: "Public Grievance & Civic Issue Reporting System",
    hero_sub: "Report potholes, water leaks, broken streetlights, or sanitation issues in under 60 seconds and track municipal resolution transparently.",
    report_cta: "Report Civic Issue",
    chatbot_cta: "Ask Civic AI Assistant",
  },
  hi: {
    brand: "नागरमित्र नागरिक पोर्टल",
    hero_title: "जन शिकायत एवं नागरिक समस्या रिपोर्टिंग प्रणाली",
    hero_sub: "गड्ढे, पानी रिसाव, खराब स्ट्रीटलाइट या सफाई की समस्या 60 सेकंड में दर्ज करें और समाधान को पारदर्शी रूप से ट्रैक करें।",
    report_cta: "शिकायत दर्ज करें",
    chatbot_cta: "नागरिक AI सहायक से पूछें",
  },
  kn: {
    brand: "ನಗರಮಿತ್ರ ನಾಗರಿಕ ಪೋರ್ಟಲ್",
    hero_title: "ಸಾರ್ವಜನಿಕ ಕುಂದುಕೊರತೆ ಮತ್ತು ನಾಗರಿಕ ಸಮಸ್ಯೆ ವರದಿ ವ್ಯವಸ್ಥೆ",
    hero_sub: "ರಸ್ತೆ ಗುಂಡಿಗಳು, ನೀರಿನ ಸೋರಿಕೆ, ಬೀದಿ ದೀಪ ಅಥವಾ ಸ್ವಚ್ಛತಾ ಸಮಸ್ಯೆಗಳನ್ನು 60 ಸೆಕೆಂಡುಗಳಲ್ಲಿ ವರದಿ ಮಾಡಿ ಮತ್ತು ಪರಿಹಾರವನ್ನು ಟ್ರ್ಯಾಕ್ ಮಾಡಿ.",
    report_cta: "ಸಮಸ್ಯೆ ವರದಿ ಮಾಡಿ",
    chatbot_cta: "ನಾಗರಿಕ AI ಸಹಾಯಕರನ್ನು ಕೇಳಿ",
  },
};

function applyLanguage(lang) {
  const dict = TRANSLATIONS[lang] || TRANSLATIONS.en;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (dict[key]) el.textContent = dict[key];
  });
  localStorage.setItem("nagarmitra_lang", lang);
}

document.addEventListener("DOMContentLoaded", () => {
  const select = document.getElementById("lang-switcher");
  if (!select) return;
  const saved = localStorage.getItem("nagarmitra_lang") || "en";
  select.value = saved;
  applyLanguage(saved);
  select.addEventListener("change", (e) => applyLanguage(e.target.value));
});
