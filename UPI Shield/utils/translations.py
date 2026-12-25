"""Multilingual translation dictionary for UPI Shield (English, Telugu, Hindi)."""

from __future__ import annotations

import streamlit as st

LANGUAGE_OPTIONS: dict[str, str] = {
    "en": "English",
    "te": "తెలుగు (Telugu)",
    "hi": "हिन्दी (Hindi)",
}

TRANSLATIONS: dict[str, dict[str, str]] = {
    "en": {
        "tagline": "Scan Smart. Stay Safe. Pay Securely.",
        "nav_dashboard": "Dashboard",
        "nav_link_scanner": "Scan UPI Link",
        "nav_qr_scanner": "Scan QR Code",
        "nav_scan_history": "Scan History",
        "nav_fraud_reports": "Fraud Reports",
        "nav_security_insights": "Security Insights",
        "nav_settings": "Settings",
        "nav_help_support": "Help & Support",
        "btn_logout": "Logout",
        "btn_scan_link": "Scan Link",
        "btn_scan_qr": "Scan QR Code",
        "btn_clear": "Clear",
        "btn_submit_report": "Submit Report",
        "btn_save_prefs": "Save Preferences",
        "btn_reset": "Reset",
        "dash_welcome": "Welcome to UPI Shield",
        "dash_subtitle": "Your Smart Protection Against UPI Frauds — real-time URL, QR & threat analysis for your account.",
        "dash_total_scans": "Total Scans",
        "dash_low_risk": "Low Risk Scans",
        "dash_medium_risk": "Medium Risk Scans",
        "dash_high_risk": "High Risk Scans",
        "dash_reported_items": "Reported Items",
        "dash_quick_actions": "Quick Actions",
        "dash_overview": "Fraud Detection Overview",
        "dash_recent_activity": "Recent Detection History",
        "dash_no_scans": "No scans recorded yet. Scan a UPI link or QR code to see your real-time statistics here.",
        "link_title": "Scan UPI Link",
        "link_subtitle": "Analyze payment URLs and UPI links safely using static heuristics, threat intelligence, and ML checks (when trained).",
        "qr_title": "Scan QR Code",
        "qr_subtitle": "Upload a QR code image to decode its UPI payment parameters and inspect it for fraud risks.",
        "history_title": "Scan History",
        "history_subtitle": "Search, filter, inspect details, or delete your private scan records.",
        "reports_title": "Fraud Reports",
        "reports_subtitle": "Report suspicious UPI IDs, URLs, and supporting evidence for review.",
        "insights_title": "Security Insights",
        "insights_subtitle": "Learn how common UPI scams work, safety checks before paying, and steps after suspected fraud.",
        "settings_title": "Settings",
        "settings_subtitle": "Manage language, theme, account profile, password security, and application info.",
        "help_title": "Help & Support",
        "help_subtitle": "User guides, risk score explanations, and frequently asked questions.",
        "risk_low": "Low Risk",
        "risk_medium": "Medium Risk",
        "risk_high": "High Risk",
        "alert_no_threats": "No known threat indicators were detected. Still verify the receiver details before payment.",
        "alert_medium_risk": "Suspicious indicators were detected. Verify the link and receiver details before proceeding.",
        "alert_high_risk": "High-risk indicators detected. Avoid proceeding with this payment until independently verified.",
        "awareness_title": "Essential UPI Security Awareness",
        "empty_history": "No scans recorded yet. Scan a UPI link or QR code to see your real-time statistics here.",
        "err_invalid_url": "Please enter a valid http://, https://, or upi:// payment link.",
        "err_no_qr": "Please upload a valid QR code image before scanning.",
        "btn_sample_link": "Sample Link",
        "lbl_enter_url": "Enter Payment Link or URL",
    },
    "te": {
        "tagline": "తెలివిగా స్కాన్ చేయండి. సురక్షితంగా ఉండండి. భద్రంగా చెల్లించండి.",
        "nav_dashboard": "డ్యాష్‌బోర్డ్",
        "nav_link_scanner": "UPI లింక్ స్కాన్",
        "nav_qr_scanner": "QR కోడ్ స్కాన్",
        "nav_scan_history": "స్కాన్ చరిత్ర",
        "nav_fraud_reports": "మోసాల నివేదికలు",
        "nav_security_insights": "భద్రతా సమాచారం",
        "nav_settings": "సెట్టింగ్స్",
        "nav_help_support": "సహాయం & మద్దతు",
        "btn_logout": "లాగ్ అవుట్",
        "btn_scan_link": "లింక్ స్కాన్ చేయండి",
        "btn_scan_qr": "QR కోడ్ స్కాన్ చేయండి",
        "btn_clear": "క్లియర్",
        "btn_submit_report": "నివేదిక పంపండి",
        "btn_save_prefs": "ప్రాధాన్యతలు సేవ్ చేయండి",
        "btn_reset": "రీసెట్",
        "dash_welcome": "UPI Shield కు స్వాగతం",
        "dash_subtitle": "UPI మోసాల నుండి మీ స్మార్ట్ రక్షణ — మీ ఖాతా కోసం నిజమైన URL, QR మరియు ముప్పు విశ్లేషణ.",
        "dash_total_scans": "మొత్తం స్కాన్లు",
        "dash_low_risk": "తక్కువ ప్రమాద స్కాన్లు",
        "dash_medium_risk": "మధ్యస్థ ప్రమాద స్కాన్లు",
        "dash_high_risk": "అధిక ప్రమాద స్కాన్లు",
        "dash_reported_items": "నివేదించిన అంశాలు",
        "dash_quick_actions": "త్వరిత చర్యలు",
        "dash_overview": "మోసాల గుర్తింపు సారాంశం",
        "dash_recent_activity": "ఇటీవలి గుర్తింపు చరిత్ర",
        "dash_no_scans": "ఇంకా స్కాన్లు లేవు. మీ గణాంకాలను చూడటానికి UPI లింక్ లేదా QR కోడ్‌ను స్కాన్ చేయండి.",
        "link_title": "UPI లింక్ స్కాన్",
        "link_subtitle": "చెల్లింపు URLలు మరియు UPI లింక్‌లను సురక్షితంగా విశ్లేషించండి.",
        "qr_title": "QR కోడ్ స్కాన్",
        "qr_subtitle": "QR కోడ్ చిత్రాన్ని అప్‌లోడ్ చేసి UPI వివరాలను మరియు మోస ప్రమాదాలను పరిశీలించండి.",
        "history_title": "స్కాన్ చరిత్ర",
        "history_subtitle": "మీ ప్రైవేట్ స్కాన్ రికార్డులను శోధించండి, ఫిల్టర్ చేయండి లేదా తొలగించండి.",
        "reports_title": "మోసాల నివేదికలు",
        "reports_subtitle": "అనుమానాస్పద UPI IDలు, URLలు మరియు ఆధారాలను నివేదించండి.",
        "insights_title": "భద్రతా సమాచారం",
        "insights_subtitle": "సాధారణ UPI మోసాలు, చెల్లింపుకు ముందు జాగ్రత్తలు మరియు మోసం జరిగితే తీసుకోవాల్సిన చర్యలు తెలుసుకోండి.",
        "settings_title": "సెట్టింగ్స్",
        "settings_subtitle": "భాష, థీమ్, ప్రొఫైల్ వివరాలు, పాస్‌వర్డ్ మార్పు మరియు యాప్ సమాచారం.",
        "help_title": "సహాయం & మద్దతు",
        "help_subtitle": "వినియోగదారు మార్గదర్శకాలు, రిస్క్ స్కోర్ వివరాలు మరియు తరచుగా అడిగే ప్రశ్నలు.",
        "risk_low": "తక్కువ ప్రమాదం (Low Risk)",
        "risk_medium": "మధ్యస్థ ప్రమాదం (Medium Risk)",
        "risk_high": "అధిక ప్రమాదం (High Risk)",
        "alert_no_threats": "ప్రస్తుతం తెలిసిన ప్రమాద సూచనలు గుర్తించబడలేదు. అయినప్పటికీ చెల్లింపుకు ముందు స్వీకర్త వివరాలను నిర్ధారించుకోండి.",
        "alert_medium_risk": "కొన్ని అనుమానాస్పద సూచనలు గుర్తించబడ్డాయి. కొనసాగించే ముందు లింక్ మరియు స్వీకర్త వివరాలను తనిఖీ చేయండి.",
        "alert_high_risk": "అధిక ప్రమాద సూచనలు గుర్తించబడ్డాయి. స్వతంత్రంగా నిర్ధారించుకునే వరకు ఈ చెల్లింపును కొనసాగించవద్దు.",
        "awareness_title": "ముఖ్యమైన UPI భద్రతా జాగ్రత్తలు",
        "empty_history": "ఇంకా స్కాన్లు లేవు. మీ గణాంకాలను చూడటానికి UPI లింక్ లేదా QR కోడ్‌ను స్కాన్ చేయండి.",
        "err_invalid_url": "దయచేసి సరైన http://, https://, లేదా upi:// చెల్లింపు లింక్‌ను నమోదు చేయండి.",
        "err_no_qr": "స్కాన్ చేయడానికి ముందు దయచేసి సరైన QR కోడ్ చిత్రాన్ని అప్‌లోడ్ చేయండి.",
        "btn_sample_link": "నమూనా లింక్",
        "lbl_enter_url": "చెల్లింపు లింక్ లేదా URL నమోదు చేయండి",
    },
    "hi": {
        "tagline": "स्मार्ट स्कैन करें। सुरक्षित रहें। सुरक्षित भुगतान करें।",
        "nav_dashboard": "डैशबोर्ड",
        "nav_link_scanner": "UPI लिंक स्कैन",
        "nav_qr_scanner": "QR कोड स्कैन",
        "nav_scan_history": "स्कैन इतिहास",
        "nav_fraud_reports": "धोखाधड़ी रिपोर्ट",
        "nav_security_insights": "सुरक्षा जानकारी",
        "nav_settings": "सेटिंग्स",
        "nav_help_support": "सहायता और समर्थन",
        "btn_logout": "लॉग आउट",
        "btn_scan_link": "लिंक स्कैन करें",
        "btn_scan_qr": "QR कोड स्कैन करें",
        "btn_clear": "साफ़ करें",
        "btn_submit_report": "रिपोर्ट सबमिट करें",
        "btn_save_prefs": "प्राथमिकताएं सहेजें",
        "btn_reset": "रीसेट करें",
        "dash_welcome": "UPI Shield में आपका स्वागत है",
        "dash_subtitle": "UPI धोखाधड़ी से आपकी स्मार्ट सुरक्षा — आपके खाते के लिए वास्तविक URL, QR और जोखिम विश्लेषण।",
        "dash_total_scans": "कुल स्कैन",
        "dash_low_risk": "कम जोखिम स्कैन",
        "dash_medium_risk": "मध्यम जोखिम स्कैन",
        "dash_high_risk": "उच्च जोखिम स्कैन",
        "dash_reported_items": "रिपोर्ट किए गए आइटम",
        "dash_quick_actions": "त्वरित कार्य",
        "dash_overview": "धोखाधड़ी पहचान सारांश",
        "dash_recent_activity": "हाल की पहचान इतिहास",
        "dash_no_scans": "अभी तक कोई स्कैन नहीं हुआ है। वास्तविक आंकड़े देखने के लिए UPI लिंक या QR कोड स्कैन करें।",
        "link_title": "UPI लिंक स्कैन",
        "link_subtitle": "भुगतान URL और UPI लिंक की सुरक्षा जांच करें।",
        "qr_title": "QR कोड स्कैन",
        "qr_subtitle": "UPI भुगतान विवरण निकालने और धोखाधड़ी जोखिम जांचने के लिए QR कोड छवि अपलोड करें।",
        "history_title": "स्कैन इतिहास",
        "history_subtitle": "अपने निजी स्कैन रिकॉर्ड खोजें, फ़िल्टर करें, देखें या हटाएं।",
        "reports_title": "धोखाधड़ी रिपोर्ट",
        "reports_subtitle": "संदिग्ध UPI ID, URL और सहायक प्रमाण रिपोर्ट करें।",
        "insights_title": "सुरक्षा जानकारी",
        "insights_subtitle": "आम UPI धोखाधड़ी के तरीके, भुगतान से पहले सावधानियां और धोखाधड़ी के बाद के कदम जानें।",
        "settings_title": "सेटिंग्स",
        "settings_subtitle": "भाषा, थीम, उपयोगकर्ता प्रोफ़ाइल, पासवर्ड बदलना और ऐप जानकारी प्रबंधित करें।",
        "help_title": "सहायता और समर्थन",
        "help_subtitle": "उपयोगकर्ता मार्गदर्शिका, जोखिम स्कोर विवरण और अक्सर पूछे जाने वाले प्रश्न।",
        "risk_low": "कम जोखिम (Low Risk)",
        "risk_medium": "मध्यम जोखिम (Medium Risk)",
        "risk_high": "उच्च जोखिम (High Risk)",
        "alert_no_threats": "कोई ज्ञात खतरे के संकेत नहीं मिले। फिर भी भुगतान से पहले प्राप्तकर्ता का विवरण सत्यापित करें।",
        "alert_medium_risk": "कुछ संदिग्ध संकेत मिले हैं। आगे बढ़ने से पहले लिंक और प्राप्तकर्ता का विवरण जांचें।",
        "alert_high_risk": "उच्च जोखिम के संकेत मिले हैं। स्वतंत्र रूप से सत्यापित किए बिना इस भुगतान को आगे न बढ़ाएं।",
        "awareness_title": "आवश्यक UPI सुरक्षा जागरूकता",
        "empty_history": "अभी तक कोई स्कैन नहीं हुआ है। वास्तविक आंकड़े देखने के लिए UPI लिंक या QR कोड स्कैन करें।",
        "err_invalid_url": "कृपया एक मान्य http://, https://, या upi:// भुगतान लिंक दर्ज करें।",
        "err_no_qr": "कृपया स्कैन करने से पहले एक मान्य QR कोड छवि अपलोड करें।",
        "btn_sample_link": "नमूना लिंक",
        "lbl_enter_url": "भुगतान लिंक या URL दर्ज करें",
    },
}

RECOMMENDATIONS_BY_LANG: dict[str, dict[str, list[str]]] = {
    "en": {
        "Low Risk": [
            "Confirm the payee's registered name inside your UPI app before entering your UPI PIN.",
            "Remember: absence of detected red flags does not guarantee 100% safety.",
            "Never share your UPI PIN, OTP, or remote screen access with anyone.",
        ],
        "Medium Risk": [
            "Pause and verify the link or QR source through an official app or trusted phone number.",
            "Do not enter bank details, OTPs, or UPI PIN on unfamiliar web pages.",
            "If the link promises unexpected cashback or urgent KYC updates, treat it as suspicious.",
        ],
        "High Risk": [
            "Do NOT proceed with payment, open the link, or enter your UPI PIN.",
            "Block the sender and report the suspicious URL or UPI ID on the Fraud Reports page.",
            "If you suspect financial loss in India, call 1930 immediately or report at cybercrime.gov.in.",
        ],
    },
    "te": {
        "Low Risk": [
            "UPI పిన్ నమోదు చేసే ముందు మీ UPI యాప్‌లో గ్రహీత పేరును తప్పకుండా సరిచూడండి.",
            "ముప్పులు కనబడకపోవడం అంటే 100% సురక్షితం అని కాదు — అప్రమత్తంగా ఉండండి.",
            "మీ UPI పిన్, OTP లేదా స్క్రీన్ షేరింగ్ యాక్సెస్ ఎవరికీ ఇవ్వవద్దు.",
        ],
        "Medium Risk": [
            "డబ్బు పంపే ముందు అధికారిక యాప్ లేదా నమ్మకమైన నంబర్ ద్వారా లింక్/QR మూలాన్ని నిర్ధారించుకోండి.",
            "తెలియని వెబ్‌సైట్లలో బ్యాంక్ వివరాలు, OTP లేదా UPI పిన్ నమోదు చేయవద్దు.",
            "ఆకస్మిక క్యాష్‌బ్యాక్ లేదా అత్యవసర KYC సందేశాలను అనుమానాస్పదంగా భావించండి.",
        ],
        "High Risk": [
            "చెల్లింపు చేయవద్దు, లింక్ తెరవవద్దు మరియు UPI పిన్ నమోదు చేయవద్దు.",
            "పంపినవారిని బ్లాక్ చేసి, Fraud Reports పేజీలో అనుమానాస్పద URL లేదా UPI ID నివేదించండి.",
            "ఆర్థిక నష్టం జరిగితే వెంటనే 1930 కు కాల్ చేయండి లేదా cybercrime.gov.in లో ఫిర్యాదు చేయండి.",
        ],
    },
    "hi": {
        "Low Risk": [
            "UPI पिन डालने से पहले अपने UPI ऐप में प्राप्तकर्ता का पंजीकृत नाम अवश्य जांचें।",
            "कोई खतरा न मिलना 100% सुरक्षा की गारंटी नहीं है — हमेशा सतर्क रहें।",
            "अपना UPI पिन, OTP या स्क्रीन-शेयरिंग एक्सेस कभी किसी के साथ साझा न करें।",
        ],
        "Medium Risk": [
            "पैसे भेजने से पहले आधिकारिक ऐप या विश्वसनीय नंबर के माध्यम से लिंक/QR स्रोत की पुष्टि करें।",
            "अनजान वेब पेजों पर बैंक विवरण, OTP या UPI पिन दर्ज न करें।",
            "अचानक कैशबैक या तत्काल KYC अपडेट वाले संदेशों को संदिग्ध मानें।",
        ],
        "High Risk": [
            "भुगतान न करें, लिंक न खोलें और अपना UPI पिन दर्ज न करें।",
            "प्रेषक को ब्लॉक करें और Fraud Reports पेज पर संदिग्ध URL या UPI ID की रिपोर्ट करें।",
            "यदि वित्तीय नुकसान हुआ है, तो तुरंत 1930 पर कॉल करें या cybercrime.gov.in पर रिपोर्ट करें।",
        ],
    },
}


def get_lang() -> str:
    """Return active language code ('en', 'te', or 'hi')."""
    lang = st.session_state.get("language", "en")
    return lang if lang in TRANSLATIONS else "en"


def t(key: str, default: str | None = None) -> str:
    """Translate a UI key using the active session language."""
    lang = get_lang()
    lang_dict = TRANSLATIONS.get(lang, TRANSLATIONS["en"])
    if key in lang_dict:
        return lang_dict[key]
    return TRANSLATIONS["en"].get(key, default if default is not None else key)


def translate_risk_category(category: str, lang: str | None = None) -> str:
    """Return localized label for Low Risk / Medium Risk / High Risk."""
    active_lang = lang if lang in TRANSLATIONS else get_lang()
    mapping = {
        "Low Risk": TRANSLATIONS[active_lang]["risk_low"],
        "Medium Risk": TRANSLATIONS[active_lang]["risk_medium"],
        "High Risk": TRANSLATIONS[active_lang]["risk_high"],
    }
    return mapping.get(category, category)


def get_recommendations_for_category(category: str, lang: str | None = None) -> list[str]:
    """Return localized safety recommendations for a risk category."""
    active_lang = lang if lang in RECOMMENDATIONS_BY_LANG else get_lang()
    return RECOMMENDATIONS_BY_LANG[active_lang].get(
        category,
        RECOMMENDATIONS_BY_LANG["en"]["Medium Risk"],
    )


AWARENESS_TIPS: dict[str, list[str]] = {
    "en": [
        "Never share your UPI PIN or OTP.",
        "Never enter your UPI PIN to receive money.",
        "Verify the receiver's name and details before paying.",
        "Avoid clicking unknown payment links.",
        "Be careful with QR codes received from strangers.",
        "Never install unknown screen-sharing applications for payment assistance.",
    ],
    "te": [
        "మీ UPI పిన్ లేదా OTP ని ఎవరితోనూ పంచుకోవద్దు.",
        "డబ్బు స్వీకరించడానికి ఎప్పుడూ మీ UPI పిన్ నమోదు చేయవద్దు.",
        "చెల్లింపుకు ముందు స్వీకర్త పేరు మరియు వివరాలను నిర్ధారించుకోండి.",
        "తెలియని చెల్లింపు లింక్‌లను క్లిక్ చేయకండి.",
        "అపరిచితుల నుండి వచ్చే QR కోడ్‌ల విషయంలో జాగ్రత్తగా ఉండండి.",
        "చెల్లింపు సహాయం కోసం తెలియని స్క్రీన్-షేరింగ్ యాప్‌లను ఇన్‌స్టాల్ చేయకండి.",
    ],
    "hi": [
        "अपना UPI पिन या OTP कभी किसी के साथ साझा न करें।",
        "पैसे प्राप्त करने के लिए कभी भी अपना UPI पिन दर्ज न करें।",
        "भुगतान करने से पहले प्राप्तकर्ता का नाम और विवरण सत्यापित करें।",
        "अनजान भुगतान लिंक पर क्लिक करने से बचें।",
        "अजनबियों से प्राप्त QR कोड के प्रति सावधान रहें।",
        "भुगतान सहायता के लिए अनजान स्क्रीन-शेयरिंग ऐप कभी इंस्टॉल न करें।",
    ],
}


def get_awareness_tips(lang: str | None = None) -> list[str]:
    """Return localized practical UPI security awareness tips."""
    active_lang = lang if lang in AWARENESS_TIPS else get_lang()
    return AWARENESS_TIPS[active_lang]
