/* ===== lane02-checker.js ===== */
/* ============================================================
   ScamRadar India — Lane 02 (upgrade): Checker logic v2
   Standalone, pure JS. NO network calls, NO DOM access.
   The user's text never leaves the device.

   API:
     analyzeInput(text, mode)
       mode: "message" | "link" | "phoneupi"  (default "message")
       -> { score: 0-100,
            band: "Low Risk" | "Risky" | "High Danger",
            reasons: [string...],      // why it looks risky (English)
            nextSteps: [string...],    // what to do now (English)
            safeSignals: [string...] } // reassuring signs (English)

   Detection covers English + Hindi/Hinglish (Roman) + Devanagari
   keywords, and leetspeak obfuscation (0TP -> OTP, P1N -> PIN,
   o.t.p -> OTP, Cyrillic lookalike letters, zero-width chars).
   All RESULT text is English; only the detection patterns are
   multilingual.

   This is a heuristic risk signal, not a final verdict.
   ============================================================ */
(function (global) {
  "use strict";

  /* ---------------- Normalization (anti-obfuscation) ---------------- */

  // Cyrillic / Greek lookalikes scammers swap in to dodge filters.
  var HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ο": "o",
    "α": "a", "е": "e", "κ": "k", "ν": "v", "ρ": "p", "τ": "t"
  };

  function normalize(text) {
    var t = String(text).toLowerCase();
    // Strip zero-width / bidi-control characters used to break keywords.
    t = t.replace(/[​-‏‪-‮⁠﻿]/g, "");
    // Homoglyphs -> Latin.
    t = t.replace(/[а-яіјѕһԁɡοακνρτ]/g, function (ch) {
      return HOMOGLYPHS[ch] || ch;
    });
    // Leetspeak: digit/symbol standing in for a letter, only when it
    // touches a letter (so real amounts / phone numbers stay intact).
    // 0TP -> otp, P1N -> pin, fr33 -> free, p@ytm -> paytm, ca$h -> cash.
    var leet = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s" };
    t = t.replace(/[0134578@$](?=[a-z])|(?<=[a-z])[0134578@$]/g, function (ch) {
      return leet[ch] || ch;
    });
    // Spaced / dotted keyword evasion: o t p, o.t.p, o-t-p, k y c ...
    ["otp", "pin", "cvv", "kyc", "upi", "atm", "rbi", "cbi"].forEach(function (w) {
      var re = new RegExp(w.split("").join("[\\s.\\-_]*"), "g");
      t = t.replace(re, w);
    });
    return t;
  }

  /* ---------------- Official domains & brand tokens ---------------- */

  var OFFICIAL_DOMAINS = [
    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com",
    "axisbank.com", "kotak.com", "pnbindia.in", "bankofbaroda.in",
    "canarabank.com", "unionbankofindia.co.in", "idbibank.in",
    "paytm.com", "phonepe.com", "google.com", "rbi.org.in",
    "gov.in", "nic.in", "bank.in", "ac.in", "cybercrime.gov.in",
    "uidai.gov.in", "incometax.gov.in", "npci.org.in", "irctc.co.in",
    "epfindia.gov.in", "pmkisan.gov.in", "digilocker.gov.in",
    "whatsapp.com", "telegram.org", "youtube.com", "amazon.in",
    "flipkart.com", "microsoft.com", "apple.com"
  ];

  // Brand / authority names abused inside lookalike domains.
  var BRAND_TOKENS = [
    "sbi", "hdfc", "icici", "axisbank", "kotak", "paytm", "phonepe",
    "googlepay", "gpay", "bhimupi", "pnb", "rbi", "uidai", "aadhaar",
    "aadhar", "incometax", "irctc", "epfo", "pmkisan", "cybercrime",
    "govt", "sarkari", "yojana"
  ];

  var SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "shorturl.at",
    "is.gd", "rebrand.ly", "goo.gl", "ow.ly", "buff.ly", "tiny.cc",
    "v.gd", "qr.ae", "s.id", "shorte.st", "adf.ly", "bc.vc", "trib.al",
    "lnkd.in", "youtu.be", "wa.me", "t.me", "telegram.me"
  ];

  var SUSPICIOUS_TLDS = [
    "xyz", "top", "click", "buzz", "fun", "live", "online", "site",
    "work", "rest", "icu", "vip", "loan", "win", "bid", "cam", "monster"
  ];

  function isOfficial(host) {
    return OFFICIAL_DOMAINS.some(function (off) {
      return host === off || host.endsWith("." + off);
    });
  }

  /* ---------------- Link extraction & parsing ---------------- */

  function extractLinks(raw) {
    var links = [];
    var masked = raw;
    var urlRe = /(https?:\/\/[^\s<>"')\]]+|www\.[^\s<>"')\]]+)/gi;
    var m;
    while ((m = urlRe.exec(raw)) !== null) {
      links.push(m[1].replace(/[.,;:!?]+$/, ""));
      masked = masked.replace(m[1], " ".repeat(m[1].length));
    }
    // Bare domains / bare IPs left in the text (skip e-mail / UPI parts).
    var bareRe = /\b((?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s<>"')\]]*)?|\d{1,3}(?:\.\d{1,3}){3}(?:\/[^\s<>"')\]]*)?)/gi;
    while ((m = bareRe.exec(masked)) !== null) {
      var before = m.index > 0 ? masked.charAt(m.index - 1) : "";
      var afterCh = masked.charAt(m.index + m[1].length);
      if (before === "@" || afterCh === "@") continue; // e-mail / UPI id part
      var cand = m[1].replace(/[.,;:!?]+$/, "");
      var tld = cand.split("/")[0].split(".").pop();
      if (!/^\d+$/.test(tld) && !/^[a-z]{2,}$/i.test(tld)) continue;
      // A plain number like 500.00 or a version string is not a domain.
      if (/^[\d.]+$/.test(cand.split("/")[0]) && cand.split("/")[0].split(".").length !== 4) continue;
      if (links.indexOf(cand) === -1) links.push(cand);
    }
    return links;
  }

  function parseLink(candidate) {
    var scheme = null;
    var rest = candidate;
    var sm = rest.match(/^(https?):\/\//i);
    if (sm) { scheme = sm[1].toLowerCase(); rest = rest.slice(sm[0].length); }
    var authority = rest.split(/[/?#]/)[0];
    var pathQuery = rest.slice(authority.length).toLowerCase();
    try { pathQuery = decodeURIComponent(pathQuery); } catch (e) { /* keep raw */ }
    var userinfo = null;
    var hostPort = authority;
    var at = authority.lastIndexOf("@");
    if (at !== -1) { userinfo = authority.slice(0, at); hostPort = authority.slice(at + 1); }
    var host = hostPort.split(":")[0].toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
    return { raw: candidate, scheme: scheme, host: host, userinfo: userinfo, pathQuery: pathQuery };
  }

  function brandInHost(host) {
    // Leet-normalize the host too: sb1-kyc -> sbi-kyc, p4ytm -> paytm.
    var flat = normalize(host);
    var labels = flat.split(/[.-]/).filter(Boolean);
    for (var i = 0; i < BRAND_TOKENS.length; i++) {
      var b = BRAND_TOKENS[i];
      for (var j = 0; j < labels.length; j++) {
        var lab = labels[j];
        if (lab === b || lab.indexOf(b) === 0 || lab.endsWith(b)) return b;
      }
    }
    return null;
  }

  /* ---------------- Message rules ----------------
     Each rule: id, weight, test(ctx), reason (English), step (English).
     ctx = { raw, t (normalized lowercase), links, mode }
     Detection patterns: English + Roman Hindi/Hinglish + Devanagari. */

  var ASK = "(batao|bataiye|bataein|bhejo|bhej do|bhejiye|dijiye|de do|dedo|share karo|share karein|share kar do|enter karo|type karo|daalo|likho|tell|send|give|share|enter|provide|बताओ|बताइए|बताएं|भेजो|भेजिए|दीजिए|दे दो|साझा करो|साझा करें|डालो|लिखो)";
  var SECRET = "(otp|pin|cvv|password|passcode|ओटीपी|पिन|पासवर्ड)";

  var RULES = [
    {
      id: "digital-arrest", weight: 42,
      test: function (c) {
        if (/(digital\s*arrest|डिजिटल\s*(अरेस्ट|गिरफ्तारी))/.test(c.t)) return true;
        var authority = /(\bpolice\b|\bcbi\b|\bed\b|enforcement directorate|customs|narcotics|crime branch|cyber cell|inspector|officer|पुलिस|सीबीआई|प्रवर्तन निदेशालय|कस्टम|अधिकारी|निरीक्षक|थाना)/.test(c.t);
        var threat = /(arrest|warrant|money laundering|hawala|\bfir\b|jail|giraftar|case darj|legal action|गिरफ्तारी|गिरफ्तार|वारंट|मनी लॉन्ड्रिंग|हवाला|केस दर्ज|जेल|एफआईआर|कानूनी कार्रवाई)/.test(c.t);
        return authority && threat;
      },
      reason: "Threat of arrest or a police/CBI/ED/customs case over phone or video — there is no such thing as 'digital arrest' in Indian law.",
      step: "Hang up. Real police never arrest anyone over a call and never ask you to transfer money to a 'safe account'."
    },
    {
      id: "safe-account-transfer", weight: 30,
      test: function (c) {
        return /(safe account|surakshit account|सुरक्षित खाते|सेफ अकाउंट).{0,40}(transfer|bhejo|ट्रांसफर|भेजो)|(transfer|ट्रांसफर).{0,40}(safe account|सुरक्षित खाते)/.test(c.t);
      },
      reason: "You are being told to move money to a 'safe account' — no bank, police force or agency ever asks for this.",
      step: "Do not transfer anything. Your money is safest where it is; call your bank on its official number instead."
    },
    {
      id: "otp-ask", weight: 42,
      test: function (c) {
        var askAfter = new RegExp(SECRET + "[^.!?\\n]{0,25}" + ASK);
        var askBefore = new RegExp(ASK + "[^.!?\\n]{0,25}" + SECRET);
        var direct = new RegExp(SECRET + "[^.!?\\n]{0,15}(maang|chahiye|lagega|required|needed|मांग|चाहिए|लगेगा)");
        // Strip warning clauses first: "bank kabhi OTP nahi maangta",
        // "do not share your OTP", "OTP kisi ko mat batao" are warnings,
        // not requests. A real request elsewhere in the text still hits.
        var cleaned = c.t
          .replace(/(kabhi|never|कभी)[^.!?\n]{0,45}(maang\w*|ask\w*|मांग\w*)/g, " ")
          .replace(/(do not share|don't share|never share|share na karein|share mat karo|kabhi share na karein)[^.!?\n]{0,30}/g, " ")
          .replace(/(otp|pin|cvv|password|ओटीपी|पिन)[^.!?\n]{0,20}(mat batao|batao mat|kisi ko mat|किसी को न बताएं|मत बताओ|साझा न करें)/g, " ")
          .replace(/(mat batao|batao mat|किसी को न बताएं|साझा न करें|मत बताओ)/g, " ");
        return askAfter.test(cleaned) || askBefore.test(cleaned) || direct.test(cleaned);
      },
      reason: "OTP / PIN / CVV / password is being asked for — no bank or genuine company ever asks for these.",
      step: "Never share OTP/PIN/CVV with anyone, even someone claiming to be bank staff. If you already shared it, call your bank's official number now and block the account."
    },
    {
      id: "guaranteed-return", weight: 32,
      test: function (c) {
        return /(guaranteed (return|profit|income)|profit guarantee|return guarantee|paisa double|paise double|double paisa|double money|100% profit|pakka profit|pakka munafa|fixed return|roz ka profit|daily profit|bina risk.{0,20}(profit|return|kamai)|पैसे दोगुने|पैसा डबल|गारंटी.{0,15}(रिटर्न|मुनाफा|लाभ)|निश्चित मुनाफा|पक्का मुनाफा|रोज़ का मुनाफा)/.test(c.t);
      },
      reason: "'Guaranteed return / money double' promise — no genuine investment can guarantee returns; this is the biggest sign of a scam.",
      step: "Do not invest on a guarantee promise. Trust only SEBI-registered advisors, and verify registration yourself."
    },
    {
      id: "unlock-fee", weight: 32,
      test: function (c) {
        if (/(withdrawal (tax|fee|charge)|unlock (fee|charge)|processing fee|release fee|clearance fee|conversion fee|security deposit.{0,20}withdraw|निकासी (शुल्क|फीस|टैक्स)|अनलॉक फीस)/.test(c.t)) return true;
        return /(withdraw|nikalne|refund|profit|पैसे निकालने|निकासी).{0,40}(pehle|pahle|first|पहले).{0,30}(bhejo|bhej|pay|deposit|jama|भेजो|जमा|भरो)/.test(c.t);
      },
      reason: "A 'withdrawal tax / unlock fee / processing fee' must be paid before money is released — genuine profits never need an upfront fee; this is how money gets trapped.",
      step: "Never pay a fee or tax to withdraw your own money. Paying one fee only brings the next fee demand; the profit never arrives."
    },
    {
      id: "task-deposit", weight: 34,
      test: function (c) {
        var task = /(like.{0,15}video|video.{0,15}like|youtube task|telegram task|task job|part.?time job|ghar baithe.{0,20}(kamai|kaam|earn)|review.{0,15}(task|job)|rating task|online task|टास्क|वीडियो लाइक|घर बैठे.{0,15}(कमाई|काम)|पार्ट.?टाइम)/.test(c.t);
        var money = /(deposit|security amount|recharge|prepaid task|vip task|advance|per day|daily earn|डिपॉजिट|जमा करो|रिचार्ज|वीआईपी टास्क|रोज़.{0,10}(₹|रुपये|कमाओ))/.test(c.t);
        return task && money;
      },
      reason: "Task / video-like job asking for a deposit or prepaid task — small payments first to win trust, then a big deposit that never comes back, is the classic pattern.",
      step: "Never pay a deposit for a task job. A genuine employer never asks for money before work."
    },
    {
      id: "upi-collect", weight: 32,
      test: function (c) {
        if (/(collect request|कलेक्ट रिक्वेस्ट)/.test(c.t)) return true;
        return /(paisa|paise|payment|amount|पैसे|पैसा).{0,30}(paane|pane|receive|milne|lene|पाने|मिलने).{0,30}(pin|approve|accept|otp|पिन)/.test(c.t) ||
               /(receive|paane|pane|पाने).{0,25}(ke liye|liye|के लिए).{0,25}(pin|approve|accept|पिन)/.test(c.t);
      },
      reason: "You are told to enter a PIN or approve a collect request to RECEIVE money — a PIN is only ever needed to SEND money, never to receive it.",
      step: "Do not approve the collect request and do not enter your PIN to 'receive' money — entering the PIN will debit your account."
    },
    {
      id: "screen-share", weight: 34,
      test: function (c) {
        return /(anydesk|teamviewer|screen ?share|screen sharing|remote access|quick support|rustdesk|airdroid|स्क्रीन शेयर)/.test(c.t);
      },
      reason: "You are told to install AnyDesk / TeamViewer / a screen-sharing app — this lets the other person see your phone and banking apps.",
      step: "Never install a screen-share or remote-access app on someone's instruction. If you already did, uninstall it now and inform your bank."
    },
    {
      id: "recovery-fee", weight: 34,
      test: function (c) {
        var recovery = /(paisa wapas|paise wapas|refund guarantee|recovery (agent|expert|team|service)|khoya paisa|scam ka paisa.{0,15}wapas|100% refund|पैसे वापस|पैसा वापस|रिकवरी)/.test(c.t);
        var fee = /(fee|charge|advance|pehle|pahle|₹|rs\.?|rupee|फीस|शुल्क|पहले|रुपये)/.test(c.t);
        return recovery && fee;
      },
      reason: "'Guaranteed money recovery' with an upfront fee — recovery agents who charge in advance are a second scam targeting scam victims; nobody can guarantee recovery.",
      step: "Do not pay any recovery agent in advance. Report on cybercrime.gov.in or call 1930 — that is the only genuine route."
    },
    {
      id: "lottery-prize", weight: 34,
      test: function (c) {
        var prize = /(lottery|kbc|kaun banega|prize jeet|lucky draw|jackpot|inaam jeet|crore jeet|winner (ho|ban|chune)|लॉटरी|लकी ड्रॉ|इनाम जीता|जैकपॉट|करोड़ जीते)/.test(c.t);
        var fee = /(fee|tax|charge|claim|processing|pehle|bhejo|deposit|gst|फीस|टैक्स|शुल्क|पहले|भेजो|जमा)/.test(c.t);
        return prize && fee;
      },
      reason: "Lottery / prize / KBC winnings that need a fee or tax paid first to claim — you cannot win a lottery you never entered.",
      step: "Never pay a fee or tax to claim a prize. If you did not buy a ticket, there is no prize."
    },
    {
      id: "loan-app", weight: 32,
      test: function (c) {
        var loan = /(instant loan|loan app|bina documents.{0,15}loan|5 minute.{0,10}loan|turant loan|personal loan.{0,10}app|तुरंत लोन|बिना दस्तावेज़.{0,10}लोन|लोन ऐप)/.test(c.t);
        var trap = /(contacts? (permission|access)|gallery (permission|access)|photo permission|processing fee|advance fee|pehle fee|membership fee|संपर्क.{0,10}अनुमति|गैलरी.{0,10}अनुमति|प्रोसेसिंग फीस)/.test(c.t);
        return loan && trap;
      },
      reason: "A loan app asking for contacts/gallery permission or an upfront processing fee — such apps later blackmail victims using their photos and contacts.",
      step: "Never give an unknown loan app contacts/gallery permission and never pay a fee before a loan. Borrow only from RBI-registered banks/NBFCs."
    },
    {
      id: "trading-group", weight: 30,
      test: function (c) {
        return /(trading group|crypto (group|tips|signal)|sure ?shot|jackpot call|option trading|forex (group|tips|signal)|telegram.{0,20}(trading|tips|signal)|ट्रेडिंग ग्रुप|क्रिप्टो टिप्स)/.test(c.t);
      },
      reason: "Crypto/trading group 'sure shot tips' — fake profit screenshots in such groups are used to make victims invest and lose money.",
      step: "Do not invest on a Telegram/WhatsApp trading group's advice, however real the screenshots look."
    },
    {
      id: "giftcard-crypto-pay", weight: 28,
      test: function (c) {
        return /(gift ?card|google play (card|code)|amazon gift).{0,35}(payment|bhejo|pay|kharid|code|भेजो)/.test(c.t) ||
               /(bitcoin|btc|usdt|crypto).{0,30}(mein|me|se|में|से).{0,20}(bhejo|payment|pay|transfer|भेजो)/.test(c.t) ||
               /(payment|pay).{0,20}(gift ?card|bitcoin|crypto|usdt)/.test(c.t);
      },
      reason: "Payment is demanded in gift cards or crypto — these payments cannot be reversed, which is exactly why scammers ask for them.",
      step: "Never pay anyone in gift cards or crypto. No genuine company or agency accepts payment this way."
    },
    {
      id: "kyc-threat", weight: 30,
      test: function (c) {
        var kyc = /(kyc|केवाईसी)/.test(c.t);
        var pressure = /(update|verify|expire|band|block|freeze|turant|abhi|link|अपडेट|सत्यापित|बंद|ब्लॉक|फ्रीज|तुरंत|अभी)/.test(c.t);
        return kyc && pressure && !/(do not share|share na karein|share mat|किसी को न बताएं)/.test(c.t);
      },
      reason: "KYC update/verify pressure with an account-block threat — banks do not block accounts through SMS/WhatsApp links; fake KYC pages steal login and OTP.",
      step: "Do not open KYC links from messages. Update KYC only inside your bank's official app or at the branch."
    },
    {
      id: "refund-bait", weight: 26,
      test: function (c) {
        var refund = /(refund|रिफंड|पैसे वापस मिलेंगे)/.test(c.t);
        var hook = /(link|pin|upi|approve|click|fee|bhejo|लिंक|पिन|क्लिक|भेजो)/.test(c.t);
        return refund && hook && !/(refund guarantee|recovery)/.test(c.t);
      },
      reason: "A refund that needs a link click, PIN or UPI approval — genuine refunds land directly in your account with no action needed.",
      step: "Do not click refund links or enter a PIN for a refund. Check your bank statement or call the bank's official number."
    },
    {
      id: "secrecy-emergency", weight: 32,
      test: function (c) {
        var secrecy = /(kisi ko mat batao|kisi ko na batao|secret rakho|ghar par mat batao|chup rakho|don't tell anyone|do not tell|किसी को मत बताओ|किसी को न बताना|गुप्त रखो)/.test(c.t);
        var emergency = /(accident|hospital|police|beta|beti|mummy|papa|bhai|behen|dost|kidnap|phas gaya|museebat|emergency|दुर्घटना|अस्पताल|बेटा|बेटी|मम्मी|पापा|भाई|बहन|मुसीबत|आपातकाल)/.test(c.t);
        return secrecy && emergency;
      },
      reason: "An emergency/authority threat combined with 'do not tell anyone' — forcing you to decide alone is the scammer's trick so nobody can stop you.",
      step: "Before sending any money, call another family member yourself and verify. The secrecy condition itself is the biggest warning sign."
    },
    {
      id: "secrecy-only", weight: 14,
      test: function (c) {
        var secrecy = /(kisi ko mat batao|kisi ko na batao|secret rakho|ghar par mat batao|don't tell anyone|do not tell|किसी को मत बताओ|किसी को न बताना|गुप्त रखो)/.test(c.t);
        var emergency = /(accident|hospital|police|beta|beti|mummy|papa|bhai|behen|dost|kidnap|phas gaya|museebat|emergency|दुर्घटना|अस्पताल|बेटा|बेटी|मम्मी|पापा|भाई|बहन|मुसीबत|आपातकाल)/.test(c.t);
        return secrecy && !emergency;
      },
      reason: "'Do not tell anyone' secrecy — a genuine bank, police officer or company never asks you to hide anything.",
      step: "Tell someone you trust what is happening. Once the secrecy breaks, the scam usually stops."
    },
    {
      id: "urgency", weight: 16,
      test: function (c) {
        return /(abhi bhejo|abhi transfer|turant (bhejo|pay|transfer|karo)|account (band|block|freeze|close) ho|last chance|aakhri mauka|immediately|urgent|jaldi karo|time khatm|aaj hi (bhejo|pay|karo)|तुरंत (भेजो|ट्रांसफर|करो)|अभी भेजो|खाता (बंद|ब्लॉक|फ्रीज)|आखिरी मौका|जल्दी करो)/.test(c.t);
      },
      reason: "Heavy time pressure ('send now', 'account will be blocked', 'last chance') — not giving you time to think is a hallmark of scams.",
      step: "Do not send money under time pressure. Pause, breathe, and talk to someone you trust before deciding."
    }
  ];

  /* ---------------- Link analysis ---------------- */

  var URL_SENSITIVE = ["kyc", "verify", "verification", "refund", "prize", "claim", "reward", "bonus", "unlock", "otp", "login", "secure", "update", "blocked", "wallet", "gift", "free", "offer", "winner", "cashback"];

  function analyzeLinks(ctx, add, addSafe) {
    ctx.links.forEach(function (candidate) {
      var p = parseLink(candidate);
      var host = p.host;
      if (!host) return;
      var official = isOfficial(host);
      var isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.indexOf("[") === 0;
      var linkModeBoost = ctx.mode === "link" ? 14 : 0;

      if (p.userinfo) {
        add(40, "The link hides its real destination behind an '@' sign — everything before '@' is decoration; the real site is '" + host + "'.",
          "Do not open this link. The '@' trick is used to make a fake site look like a bank or government site.");
      }
      if (isIp) {
        add(35 + linkModeBoost, "The link goes to a raw IP address (" + host + ") instead of a named website — genuine banks and government sites never do this.",
          "Do not open IP-address links, and never enter login, OTP or card details on such a page.");
      }
      if (host.indexOf("xn--") !== -1) {
        add(35 + linkModeBoost, "The domain uses punycode ('xn--'), which can disguise lookalike letters so a fake site appears to be a real bank/government name.",
          "Do not trust the name you see in this link. Type the official website address yourself instead.");
      }
      if (p.scheme === "http") {
        add(official ? 10 : 18, "The link uses plain http, not secure https — details entered on such a page can be read or altered in transit.",
          "Never enter login, OTP, PIN or card details on an http page.");
      }
      if (official) {
        if (!p.userinfo && !isIp) {
          addSafe("The link points to an official domain (" + host + ") — a good sign, though typing the address yourself is still safest.", -12);
        }
        return; // brand/keyword/TLD checks do not apply to official hosts
      }

      var shortener = SHORTENERS.indexOf(host) !== -1;
      if (shortener) {
        add(20 + linkModeBoost, "This is a shortened/redirect link (" + host + ") — the real destination is hidden until you open it.",
          "Do not open unknown shortened links, especially when money, OTP or login is mentioned.");
      }

      var brand = brandInHost(host);
      var govLike = /(^|[.-])(gov|govt|nic|sarkar)/.test(normalize(host)) || host.endsWith(".gov") ;
      if (brand || govLike) {
        add(38, "The domain '" + host + "' imitates a bank/government name but is NOT an official domain — lookalike domains are built to steal login and OTP.",
          "Do not log in through this link. Open your bank's official app, or type the official website address yourself.");
      }

      var tld = host.split(".").pop();
      if (SUSPICIOUS_TLDS.indexOf(tld) !== -1) {
        add(14, "The domain ends in '." + tld + "', an ending heavily abused by fake banking/prize pages and almost never used by genuine Indian banks or government sites.",
          "Treat '." + tld + "' links about money, KYC or prizes as unsafe until proven otherwise.");
      }

      var haystack = (host + p.pathQuery).replace(/[-_/]/g, " ");
      var foundWords = URL_SENSITIVE.filter(function (w) {
        return new RegExp("(^|[^a-z])" + w + "([^a-z]|$)").test(haystack) || haystack.indexOf(w) !== -1;
      });
      var strongWords = foundWords.filter(function (w) {
        return ["kyc", "verify", "verification", "refund", "prize", "claim", "otp", "unlock"].indexOf(w) !== -1;
      });
      if (strongWords.length) {
        add(24, "The link itself contains bait words (" + strongWords.join(", ") + ") — fake KYC/verify/refund/prize pages use exactly these words in the address.",
          "Do not enter any details on a page reached through a KYC/verify/refund/prize link from a message.");
      } else if (foundWords.length) {
        add(12, "The link contains sensitive words (" + foundWords.join(", ") + ") on an unofficial domain.",
          "Be careful: unofficial pages asking for login or account details are usually phishing pages.");
      }

      var labels = host.split(".");
      if (labels.length >= 4) {
        add(12, "The domain has many sub-parts (" + host + ") — scammers stack names like 'sbi.secure.verify...' so the real ending is easy to miss.",
          "Read a domain from the right: only the part just before the final ending shows who really owns the site.");
      }
      if ((host.match(/-/g) || []).length >= 3) {
        add(10, "The domain is stuffed with hyphens (" + host + "), a common lookalike-domain pattern.",
          "Genuine bank and government domains are short and simple; hyphen-stuffed names deserve suspicion.");
      }
    });
  }

  /* ---------------- Phone / UPI analysis ---------------- */

  var KNOWN_UPI_HANDLES = [
    "okaxis", "okhdfcbank", "okicici", "oksbi", "okbizaxis", "ybl", "ibl",
    "axl", "paytm", "upi", "apl", "rapl", "sbi", "hdfcbank", "icici",
    "axisbank", "kotak", "pnb", "barodampay", "mahb", "cnrb", "unionbank",
    "idfcbank", "yesbank", "rbl", "federal", "indus", "dbs", "hsbc",
    "citi", "sc", "boi", "cbin", "kvb", "tmb", "aubank", "equitas"
  ];

  var UPI_IMPERSONATION = /(sbi|hdfc|icici|axis|kotak|paytm|phonepe|rbi|uidai|kyc|refund|prize|reward|claim|support|helpdesk|customercare|customer\.care|officer|police|govt?|verify|loan|winner|bonus|cashback)/;

  function analyzePhoneUpi(ctx, add, addSafe) {
    var raw = ctx.raw;

    // --- UPI ids ---
    var upiRe = /\b([a-z0-9][a-z0-9._-]{1,})@([a-z][a-z0-9]{1,})\b/gi;
    var m;
    var sawUpi = false;
    while ((m = upiRe.exec(raw)) !== null) {
      var after = raw.charAt(upiRe.lastIndex);
      if (after === ".") continue; // e-mail address, not a UPI id
      sawUpi = true;
      var local = m[1].toLowerCase();
      var handle = m[2].toLowerCase();
      var known = KNOWN_UPI_HANDLES.indexOf(handle) !== -1;
      if (UPI_IMPERSONATION.test(local)) {
        add(ctx.mode === "phoneupi" ? 68 : 42, "The UPI id '" + m[0] + "' uses a bank/government/prize-style name — genuine banks and agencies do not collect money through such personal-looking UPI ids.",
          "Do not pay this UPI id. Verify any payment demand through the official app or number first.");
      } else if (!known) {
        add(ctx.mode === "phoneupi" ? 34 : 18,
          "The UPI handle '@" + handle + "' is not a recognised bank/app handle, so the receiver's identity cannot be trusted from the id alone.",
          "Before paying, confirm the receiver's name shown in your UPI app matches the person or business you intend to pay.");
      } else {
        addSafe("The UPI handle '@" + handle + "' is a recognised bank/app handle — but a handle alone never proves who the receiver is.", ctx.mode === "phoneupi" ? -6 : 0);
        if (ctx.mode === "phoneupi") {
          add(10, "A UPI id by itself does not prove the receiver is genuine; anyone can create one in minutes.", null);
        }
      }
    }

    // --- Phone numbers ---
    var phoneRe = /(\+?\d[\d\s-]{7,}\d)/g;
    var sawPhone = false;
    while ((m = phoneRe.exec(raw)) !== null) {
      var digits = m[1].replace(/\D/g, "");
      var hasPlus = m[1].trim().charAt(0) === "+";
      if (digits.length < 10 || digits.length > 15) continue;
      if (digits === "1930") continue;
      sawPhone = true;
      if (/^1800/.test(digits) || /^1860/.test(digits)) {
        addSafe("This looks like a toll-free (1800/1860) number, the kind banks and companies use — still confirm it matches the number on your card or the official website.", -8);
      } else if (/^1900/.test(digits)) {
        add(30, "This is a premium-rate (1900) number — calling it can itself cost you money.",
          "Do not call premium-rate numbers sent by unknown senders.");
      } else if (hasPlus && digits.indexOf("91") !== 0) {
        add(ctx.mode === "phoneupi" ? 34 : 16,
          "This is an international number (not +91) — bank/police impersonation and missed-call scams commonly use foreign numbers.",
          "Do not call back unknown international numbers, and never share OTP or bank details on such a call.");
      } else if (ctx.mode === "phoneupi" && !sawUpi) {
        var mobile = digits.replace(/^91(?=\d{10}$)/, "").replace(/^0(?=\d{10}$)/, "");
        if (/^[6-9]\d{9}$/.test(mobile)) {
          add(12, "This is an ordinary personal mobile number — a bank, police officer or company would not use a personal mobile for official money matters.",
            "If this number asks for money, OTP or documents, verify through the official number/app before doing anything.");
        }
      }
    }

    // --- Sender ID (e.g. VM-SBIINB, AD-HDFCBK) ---
    if (/\b[A-Z]{2}-[A-Z]{6}\b/.test(raw)) {
      addSafe("The sender ID follows the official bulk-SMS format (like VM-SBIINB) — a mild good sign, though sender IDs can be imitated.", -6);
    }
    if (/\b1930\b/.test(raw) || /cybercrime\.gov\.in/i.test(raw)) {
      addSafe("The official cyber-fraud helpline 1930 / cybercrime.gov.in is mentioned — genuine alerts point you there.", -8);
    }
  }

  /* ---------------- Safe signals (message level) ---------------- */

  function analyzeSafeSignals(ctx, hitIds, addSafe) {
    if (!hitIds["otp-ask"] &&
        /(do not share|don't share|never share|share na karein|share mat|kabhi share na|bank kabhi.{0,20}(otp|pin).{0,15}(nahi|na) maang|kabhi (otp|pin).{0,15}nahi maang|किसी को न बताएं|साझा न करें|बैंक कभी.{0,20}(ओटीपी|पिन).{0,15}नहीं मांग)/.test(ctx.t)) {
      addSafe("The message warns you NOT to share OTP/PIN — that is the mark of a genuine bank alert, not a scam.", -15);
    }
  }

  /* ---------------- Core ---------------- */

  var BAND_STEPS = {
    "Low Risk": [
      "No big risk signals were found, but never share OTP/PIN with anyone.",
      "If you need to open a link, open the official website/app yourself instead of using a link from a message.",
      "If in doubt, call the bank/company on its official number and confirm."
    ],
    "Risky": [
      "Do not send money or open any link yet — pause and verify first.",
      "Call the bank/company named in the message on its official number and check whether this is genuine.",
      "Show this message to someone you trust — a second pair of eyes often spots the scam.",
      "If it looks like fraud, call 1930 or report at cybercrime.gov.in."
    ],
    "High Danger": [
      "Do not send money, do not share OTP/PIN, do not open links, do not install any app.",
      "End the call/chat — replying only lets the scammer apply more pressure.",
      "If money has already been sent, call 1930 immediately and inform your bank — the first hour matters most.",
      "Report at cybercrime.gov.in and keep screenshots as evidence."
    ]
  };

  function bandFor(score) {
    if (score >= 65) return "High Danger";
    if (score >= 30) return "Risky";
    return "Low Risk";
  }

  function analyzeInput(text, mode) {
    mode = (mode === "link" || mode === "phoneupi") ? mode : "message";
    var raw = (text === null || text === undefined) ? "" : String(text);
    if (!raw.trim()) {
      return {
        score: 0, band: "Low Risk",
        reasons: ["Nothing was entered — paste the message, link, or phone/UPI id you received so it can be checked."],
        nextSteps: ["Paste the SMS, WhatsApp message, link, or number exactly as you received it, then check again."],
        safeSignals: []
      };
    }

    var ctx = { raw: raw, t: normalize(raw), links: extractLinks(raw), mode: mode };
    var score = 0;
    var reasons = [], nextSteps = [], safeSignals = [];
    var hitIds = {};

    function add(weight, reason, step) {
      score += weight;
      if (reason && reasons.indexOf(reason) === -1) reasons.push(reason);
      if (step && nextSteps.indexOf(step) === -1) nextSteps.push(step);
    }
    function addSafe(text2, weight) {
      score += (weight || 0);
      if (text2 && safeSignals.indexOf(text2) === -1) safeSignals.push(text2);
    }
    RULES.forEach(function (rule) {
      var hit = false;
      try { hit = !!rule.test(ctx); } catch (e) { hit = false; }
      if (hit) { hitIds[rule.id] = true; add(rule.weight, rule.reason, rule.step); }
    });

    // Link + phone/UPI checks run in every mode (a scam message often
    // carries a link or a UPI id), with mode-aware weighting inside.
    analyzeLinks(ctx, add, addSafe);
    analyzePhoneUpi(ctx, add, addSafe);
    analyzeSafeSignals(ctx, hitIds, addSafe);

    // In link mode, input with no detectable link is itself a caution.
    if (mode === "link" && ctx.links.length === 0) {
      add(15, "No recognisable link/domain was found in the input, so the destination cannot be verified.", null);
    }
    if (mode === "phoneupi" && !/@/.test(raw) && !/\d{10}/.test(raw.replace(/[\s-]/g, ""))) {
      add(15, "No recognisable phone number or UPI id was found in the input, so the identity cannot be verified.", null);
    }

    score = Math.max(0, Math.min(100, Math.round(score)));
    var band = bandFor(score);

    if (reasons.length === 0) {
      reasons.push("No major risk signals were found in this input — no money/OTP demand, no threat, and no suspicious link.");
    }
    if (safeSignals.length === 0 && band === "Low Risk") {
      safeSignals.push("Nothing in this input asks for money, OTP, PIN, or urgent action.");
    }

    BAND_STEPS[band].forEach(function (s) {
      if (nextSteps.indexOf(s) === -1) nextSteps.push(s);
    });
    nextSteps = nextSteps.slice(0, 6);

    return { score: score, band: band, reasons: reasons, nextSteps: nextSteps, safeSignals: safeSignals };
  }

  /* ---------------- Exports ---------------- */
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { analyzeInput: analyzeInput };
  }
  global.ScamRadarCheckerV2 = { analyzeInput: analyzeInput };
  global.analyzeInput = analyzeInput;

  })(typeof window!=="undefined"?window:this);

/* ===== lane03-voice-speak.js ===== */
/* ScamRadar India — Lane 03: Voice Speak
 * Web Speech API (speechSynthesis) module. No network. No dependencies.
 * Exposes: window.ScamVoice
 *
 * Usage:
 *   ScamVoice.speak("Hello, this looks like a scam.");
 *   ScamVoice.stop();
 *   ScamVoice.toggle();               // -> boolean (new enabled state)
 *   ScamVoice.onStateChange(fn);      // fn({speaking, paused, enabled, supported})
 *   ScamVoice.speakCheckerResult(result);
 *   <button data-listen-target="#section-id">Listen</button>
 */
(function (global) {
  "use strict";

  var STORAGE_KEY = "scamradar.voice.enabled";
  var DEFAULT_RATE = 0.95;   // slightly slower than 1.0 = clearer for warnings
  var DEFAULT_PITCH = 1.0;   // natural
  var PREFERRED_LANG = "en-IN";

  var synth = (typeof global !== "undefined" && "speechSynthesis" in global)
    ? global.speechSynthesis
    : null;
  var Utterance = (typeof global !== "undefined" && "SpeechSynthesisUtterance" in global)
    ? global.SpeechSynthesisUtterance
    : null;
  var supported = !!(synth && Utterance);

  /* ---------------- enabled state (default ON, persisted) ---------------- */

  function readEnabled() {
    try {
      var raw = global.localStorage && global.localStorage.getItem(STORAGE_KEY);
      if (raw === null || raw === undefined) return true; // default ON
      return raw !== "0" && raw !== "false" && raw !== "off";
    } catch (e) {
      return true; // private mode / blocked storage: default ON, in-memory only
    }
  }

  var enabled = readEnabled();

  function persistEnabled() {
    try {
      if (global.localStorage) {
        global.localStorage.setItem(STORAGE_KEY, enabled ? "1" : "0");
      }
    } catch (e) { /* storage unavailable: keep in-memory state */ }
  }

  /* ---------------- speaking state + callbacks ---------------- */

  var speaking = false;
  var paused = false;
  var currentText = "";
  var currentButton = null;
  var listeners = [];

  function snapshot() {
    return {
      speaking: speaking,
      paused: paused,
      enabled: enabled,
      supported: supported,
      text: currentText
    };
  }

  function emit() {
    var state = snapshot();
    listeners.slice().forEach(function (fn) {
      try { fn(state); } catch (e) { /* listener errors must not break speech */ }
    });
    syncButtons();
  }

  function onStateChange(fn) {
    if (typeof fn !== "function") return function () {};
    listeners.push(fn);
    try { fn(snapshot()); } catch (e) {}
    return function unsubscribe() {
      var i = listeners.indexOf(fn);
      if (i !== -1) listeners.splice(i, 1);
    };
  }

  /* ---------------- voice selection: en-IN first ---------------- */

  var cachedVoice = null;

  function pickVoice() {
    if (!supported) return null;
    var voices = [];
    try { voices = synth.getVoices() || []; } catch (e) { voices = []; }
    if (!voices.length) return cachedVoice;

    function langOf(v) { return (v.lang || "").replace("_", "-").toLowerCase(); }
    function nameOf(v) { return (v.name || "").toLowerCase(); }

    var tiers = [
      // 1. Exact en-IN, preferring a named Indian voice
      function (v) { return langOf(v) === "en-in" && /india|indian|heera|ravi|priya|neerja|prabhat/.test(nameOf(v)); },
      // 2. Any en-IN
      function (v) { return langOf(v) === "en-in"; },
      // 3. Any voice whose name says India/Indian
      function (v) { return /india|indian/.test(nameOf(v)); },
      // 4. hi-IN (familiar accent for many Indian listeners)
      function (v) { return langOf(v) === "hi-in"; },
      // 5. en-GB, then en-US, then any English
      function (v) { return langOf(v) === "en-gb"; },
      function (v) { return langOf(v) === "en-us"; },
      function (v) { return langOf(v).indexOf("en") === 0; },
      // 6. Browser default
      function (v) { return !!v.default; }
    ];

    for (var t = 0; t < tiers.length; t++) {
      for (var i = 0; i < voices.length; i++) {
        if (tiers[t](voices[i])) { cachedVoice = voices[i]; return cachedVoice; }
      }
    }
    cachedVoice = voices[0] || null;
    return cachedVoice;
  }

  if (supported && typeof synth.addEventListener === "function") {
    // Voices often load asynchronously (Chrome). Re-pick when they arrive.
    synth.addEventListener("voiceschanged", function () { pickVoice(); });
  }
  pickVoice();

  /* ---------------- text helpers ---------------- */

  function cleanText(text) {
    return String(text == null ? "" : text)
      .replace(/https?:\/\/\S+/gi, " link ")        // don't spell out URLs
      .replace(/[*_#>`~|]/g, " ")                   // markdown / symbols
      .replace(/\s+/g, " ")
      .trim();
  }

  // Chrome silently cuts very long utterances; speak sentence-sized chunks
  // as one queued sequence (still one voice at a time).
  function chunkText(text, maxLen) {
    maxLen = maxLen || 180;
    if (text.length <= maxLen) return [text];
    var sentences = text.match(/[^.!?]+[.!?]+["')\]]*\s*|[^.!?]+$/g) || [text];
    var chunks = [];
    var buf = "";
    sentences.forEach(function (s) {
      s = s.trim();
      if (!s) return;
      if (s.length > maxLen) {
        if (buf) { chunks.push(buf); buf = ""; }
        // Hard-split an over-long sentence on word boundaries.
        var words = s.split(" ");
        var part = "";
        words.forEach(function (w) {
          if ((part + " " + w).trim().length > maxLen && part) {
            chunks.push(part.trim()); part = w;
          } else { part = (part + " " + w).trim(); }
        });
        if (part) chunks.push(part);
        return;
      }
      if ((buf + " " + s).trim().length > maxLen && buf) {
        chunks.push(buf); buf = s;
      } else {
        buf = (buf + " " + s).trim();
      }
    });
    if (buf) chunks.push(buf);
    return chunks.length ? chunks : [text];
  }

  /* ---------------- core speak / stop / pause / resume ---------------- */

  var speakToken = 0; // increments per speak/stop so stale onend can't flip state

  function finish(token) {
    if (token !== speakToken) return;
    speaking = false;
    paused = false;
    currentText = "";
    currentButton = null;
    emit();
  }

  /**
   * speak(text, opts?) -> boolean (true if speech started)
   * opts: { force, rate, pitch, lang, button, onend }
   * Respects the enabled toggle unless opts.force === true
   * (explicit Listen-button taps pass force, so a deliberate tap always speaks).
   * One voice at a time: any current speech is cancelled first.
   */
  function speak(text, opts) {
    opts = opts || {};
    var clean = cleanText(text);
    if (!supported || !clean) { emit(); return false; }
    if (!enabled && !opts.force) return false;

    stopInternal(); // one voice at a time

    var token = ++speakToken;
    var chunks = chunkText(clean);
    var remaining = chunks.length;

    speaking = true;
    paused = false;
    currentText = clean;
    currentButton = opts.button || null;
    emit();

    chunks.forEach(function (chunk) {
      var u = new Utterance(chunk);
      var voice = pickVoice();
      if (voice) u.voice = voice;
      u.lang = opts.lang || (voice && voice.lang) || PREFERRED_LANG;
      u.rate = typeof opts.rate === "number" ? opts.rate : DEFAULT_RATE;
      u.pitch = typeof opts.pitch === "number" ? opts.pitch : DEFAULT_PITCH;
      u.volume = 1;
      u.onend = u.onerror = function () {
        remaining -= 1;
        if (remaining <= 0) {
          finish(token);
          if (typeof opts.onend === "function") {
            try { opts.onend(); } catch (e) {}
          }
        }
      };
      try { synth.speak(u); } catch (e) { finish(token); }
    });

    // Some browsers need a nudge if a previous cancel left the queue paused.
    try { if (synth.paused) synth.resume(); } catch (e) {}
    return true;
  }

  function stopInternal() {
    speakToken += 1;
    if (supported) {
      try { synth.cancel(); } catch (e) {}
    }
    speaking = false;
    paused = false;
    currentText = "";
    currentButton = null;
  }

  function stop() {
    stopInternal();
    emit();
  }

  /** Pause if the platform supports it. Returns true if now paused. */
  function pause() {
    if (!supported || !speaking || paused) return false;
    try {
      synth.pause();
      // Android Chrome may ignore pause(); trust synth.paused when readable.
      paused = (typeof synth.paused === "boolean") ? synth.paused : true;
    } catch (e) { paused = false; }
    emit();
    return paused;
  }

  function resume() {
    if (!supported || !paused) return false;
    try { synth.resume(); } catch (e) {}
    paused = false;
    emit();
    return true;
  }

  /* ---------------- toggle ---------------- */

  function isEnabled() { return enabled; }

  function setEnabled(value) {
    enabled = !!value;
    persistEnabled();
    if (!enabled) stopInternal(); // turning voice off silences current speech
    emit();
    return enabled;
  }

  function toggle() { return setEnabled(!enabled); }

  /* ---------------- checker-result speech text ---------------- */

  function asList(value) {
    if (!value) return [];
    if (Array.isArray(value)) {
      return value.map(function (v) {
        if (v == null) return "";
        if (typeof v === "string") return v;
        return v.label || v.title || v.text || v.reason || v.message || "";
      }).filter(Boolean);
    }
    return [String(value)];
  }

  function sentence(s) {
    s = cleanText(s);
    if (!s) return "";
    return /[.!?]$/.test(s) ? s : s + ".";
  }

  /**
   * buildCheckerSpeech(result) -> string
   * Accepts the checker's result in its common shapes; every field optional:
   * { verdict|riskLevel|level|label, score|riskScore, title, summary|message,
   *   reasons[]|flags[]|signals[], advice[]|recommendation|action, category }
   */
  function buildCheckerSpeech(result) {
    if (!result || typeof result !== "object") {
      return "Scam check complete. Please read the result on your screen.";
    }
    var parts = ["Scam check result."];

    var verdict = result.verdict || result.riskLevel || result.level ||
                  result.label || result.risk || "";
    var score = (typeof result.score === "number") ? result.score
      : (typeof result.riskScore === "number") ? result.riskScore : null;

    if (verdict) {
      var v = cleanText(verdict);
      // "HIGH" -> "High risk", "Likely scam" stays as-is.
      if (/^(high|medium|moderate|low|critical|severe)$/i.test(v)) v = v.toLowerCase() + " risk";
      parts.push(sentence(v.charAt(0).toUpperCase() + v.slice(1)));
    } else if (score !== null) {
      parts.push(score >= 70 ? "High risk." : score >= 40 ? "Medium risk." : "Low risk.");
    }
    if (score !== null) {
      parts.push("Risk score " + Math.round(score) + " out of 100.");
    }
    if (result.category) parts.push(sentence("Category: " + result.category));
    if (result.title) parts.push(sentence(result.title));
    var summary = result.summary || result.message || result.description || "";
    if (summary) parts.push(sentence(summary));

    var reasons = asList(result.reasons || result.flags || result.signals || result.warnings);
    if (reasons.length) {
      parts.push(reasons.length === 1 ? "One warning sign found." :
        reasons.length + " warning signs found.");
      reasons.slice(0, 5).forEach(function (r, i) {
        parts.push(sentence("Sign " + (i + 1) + ": " + r));
      });
      if (reasons.length > 5) {
        parts.push("And " + (reasons.length - 5) + " more on your screen.");
      }
    }

    var advice = asList(result.advice || result.recommendation ||
                        result.recommendations || result.action || result.nextSteps);
    if (advice.length) {
      parts.push("What to do:");
      advice.slice(0, 4).forEach(function (a) { parts.push(sentence(a)); });
    } else if ((score !== null && score >= 40) || /high|critical|scam/i.test(String(verdict))) {
      parts.push("Do not send money. Do not share any OTP or password. " +
                 "If you already paid, call your bank and report on cybercrime dot gov dot in, or dial 1930.");
    } else {
      parts.push("Stay alert. Never share any OTP or password with anyone.");
    }

    return cleanText(parts.join(" "));
  }

  /**
   * speakCheckerResult(result, opts?) -> boolean
   * Auto-speak after a check: respects the enabled toggle (default ON),
   * so it speaks automatically unless the user turned voice off.
   */
  function speakCheckerResult(result, opts) {
    return speak(buildCheckerSpeech(result), opts || {});
  }

  /* ---------------- Listen buttons: [data-listen-target] ----------------
   * <button data-listen-target="#about">🔊 Listen</button>
   * <button data-listen-target="about">Listen</button>        (bare id works)
   * <button data-listen-text="Exact words to speak">Listen</button>
   * Optional: data-listen-label="About this section" prefixes the heading.
   * Tapping the same button while it speaks stops playback (toggle).
   * A deliberate tap always speaks (force), even if auto-voice is OFF.
   */

  function resolveTargetText(btn) {
    var direct = btn.getAttribute("data-listen-text");
    if (direct) return direct;
    var sel = btn.getAttribute("data-listen-target");
    if (!sel) return "";
    var el = null;
    try { el = document.querySelector(sel); } catch (e) { el = null; }
    if (!el) el = document.getElementById(sel.replace(/^#/, ""));
    if (!el) return "";
    var clone = el.cloneNode(true);
    // Don't read nested buttons / scripts / hidden helper text aloud.
    clone.querySelectorAll("button, script, style, [aria-hidden='true'], .sr-only")
      .forEach(function (n) { n.remove(); });
    var label = btn.getAttribute("data-listen-label");
    var body = cleanText(clone.innerText || clone.textContent || "");
    return label ? cleanText(label) + ". " + body : body;
  }

  function syncButtons() {
    if (typeof document === "undefined") return;
    document.querySelectorAll("[data-listen-target], [data-listen-text]")
      .forEach(function (btn) {
        var active = speaking && currentButton === btn;
        btn.classList.toggle("is-speaking", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
        if (!supported) {
          btn.disabled = true;
          btn.setAttribute("aria-disabled", "true");
          btn.title = "Voice is not supported in this browser";
        }
        var labelEl = btn.querySelector("[data-listen-label-text]");
        if (labelEl) {
          if (!labelEl.dataset.originalText) {
            labelEl.dataset.originalText = labelEl.textContent;
          }
          labelEl.textContent = active ? "Stop" : labelEl.dataset.originalText;
        }
      });
  }

  function bindListenButtons(root) {
    if (typeof document === "undefined") return 0;
    var scope = root && root.querySelectorAll ? root : document;
    var bound = 0;
    scope.querySelectorAll("[data-listen-target], [data-listen-text]")
      .forEach(function (btn) {
        if (btn.dataset.scamVoiceBound === "1") return;
        btn.dataset.scamVoiceBound = "1";
        bound += 1;
        if (!btn.hasAttribute("aria-pressed")) btn.setAttribute("aria-pressed", "false");
        btn.addEventListener("click", function () {
          if (speaking && currentButton === btn) { stop(); return; }
          var text = resolveTargetText(btn);
          if (text) speak(text, { force: true, button: btn });
        });
      });
    syncButtons();
    return bound;
  }

  function init() {
    bindListenButtons(document);
    emit();
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", init);
    } else {
      init();
    }
  }

  /* ---------------- public API ---------------- */

  global.ScamVoice = {
    supported: supported,
    speak: speak,
    stop: stop,
    pause: pause,
    resume: resume,
    toggle: toggle,
    setEnabled: setEnabled,
    isEnabled: isEnabled,
    isSpeaking: function () { return speaking; },
    isPaused: function () { return paused; },
    onStateChange: onStateChange,
    // Alias matching the "speaking state callback" wording:
    setSpeakingCallback: onStateChange,
    buildCheckerSpeech: buildCheckerSpeech,
    checkerResultText: buildCheckerSpeech,
    speakCheckerResult: speakCheckerResult,
    bindListenButtons: bindListenButtons,
    init: init,
    getVoice: pickVoice,
    refreshVoices: pickVoice,
    storageKey: STORAGE_KEY
  };
})(typeof window !== "undefined" ? window : this);

/* ===== lane04-voice-input.js ===== */
/**
 * ScamRadar India — Lane 04: Voice Input
 * ---------------------------------------
 * SpeechRecognition / webkitSpeechRecognition mic module.
 *
 * - Primary language: en-IN (Indian English; also copes well with the
 *   Hinglish / Roman-Hindi phrasing common in scam calls & messages).
 * - Fallback language: hi-IN — used automatically ONCE if the browser
 *   reports `language-not-supported` for en-IN, and available any time
 *   via setLanguage('hi-IN') / init({ lang: 'hi-IN' }).
 * - Interim results are written live into the checker textarea.
 * - Start / stop / toggle, full error handling, NEVER throws / crashes:
 *   every public method is wrapped and returns a boolean / state object.
 *
 * Usage (auto-init also runs on DOMContentLoaded if a mic button exists):
 *   <script src="lanes/upgrade/lane04-voice-input.js"></script>
 *   ScamRadarVoiceInput.init({
 *     textarea: '#checker-text',        // element | selector (optional, auto-detected)
 *     button:   '#voice-input-btn',     // element | selector (optional, auto-detected)
 *     status:   '#voice-input-status',  // element | selector (optional, auto-detected)
 *     lang: 'en-IN',                    // 'en-IN' (default) | 'hi-IN'
 *     onStateChange: function (state) {},
 *     onError: function (message, code) {}
 *   });
 *
 * No dependencies. Safe to include on any page, supported browser or not.
 */
(function (global) {
  'use strict';

  var FALLBACK_MESSAGE =
    'Voice input is not supported in this browser — type or paste instead';

  var PRIMARY_LANG = 'en-IN';
  var FALLBACK_LANG = 'hi-IN';

  var TEXTAREA_SELECTORS = [
    '[data-voice-target]',
    '#checker-text',
    '#checkerTextarea',
    '#checker-textarea',
    '#scam-text',
    '#message-text',
    'textarea'
  ];

  var BUTTON_SELECTORS = [
    '[data-voice-button]',
    '#voice-input-btn',
    '#voiceInputBtn',
    '#mic-btn',
    '#micBtn'
  ];

  var STATUS_SELECTORS = [
    '[data-voice-status]',
    '#voice-input-status',
    '#voiceInputStatus',
    '#mic-status'
  ];

  var ERROR_MESSAGES = {
    'not-allowed':
      'Microphone access was blocked. Allow microphone permission in your browser, or type or paste instead.',
    'service-not-allowed':
      'Voice input is blocked by the browser. Type or paste instead.',
    'no-speech':
      'No speech was heard. Tap the mic and try again, or type or paste instead.',
    'audio-capture':
      'No microphone was found. Connect a microphone, or type or paste instead.',
    'network':
      'Voice input needs an internet connection. Check your connection, or type or paste instead.',
    'language-not-supported':
      'This voice language is not supported here. Type or paste instead.',
    'bad-grammar':
      'Voice input could not start. Type or paste instead.',
    'aborted': '' // user / code stopped it — not an error worth showing
  };

  var state = {
    supported: false,
    listening: false,
    lang: PRIMARY_LANG,
    lastError: null,
    lastErrorCode: null
  };

  var recognition = null;
  var textareaEl = null;
  var buttonEl = null;
  var statusEl = null;
  var callbacks = { onStateChange: null, onError: null, onResult: null };
  var baseText = '';        // textarea content captured when listening starts
  var finalTranscript = ''; // confirmed text for the current session
  var triedFallbackLang = false;
  var wantListening = false; // user intent, survives auto-restarts / lang retry
  var initialised = false;
  var buttonBound = false;

  /* ------------------------------------------------------------------ */
  /* Helpers — everything defensive, nothing throws                      */
  /* ------------------------------------------------------------------ */

  function safe(fn, fallback) {
    try {
      return fn();
    } catch (e) {
      return fallback;
    }
  }

  function getRecognitionCtor() {
    return safe(function () {
      return global.SpeechRecognition || global.webkitSpeechRecognition || null;
    }, null);
  }

  function resolveElement(input, selectors) {
    return safe(function () {
      if (!input) {
        for (var i = 0; i < selectors.length; i++) {
          var found = document.querySelector(selectors[i]);
          if (found) return found;
        }
        return null;
      }
      if (typeof input === 'string') return document.querySelector(input);
      if (input && typeof input === 'object' && input.nodeType === 1) return input;
      return null;
    }, null);
  }

  function snapshot() {
    return {
      supported: state.supported,
      listening: state.listening,
      lang: state.lang,
      lastError: state.lastError,
      lastErrorCode: state.lastErrorCode,
      fallbackMessage: FALLBACK_MESSAGE
    };
  }

  function emitState() {
    if (typeof callbacks.onStateChange === 'function') {
      safe(function () { callbacks.onStateChange(snapshot()); });
    }
  }

  function setStatus(message) {
    safe(function () {
      if (!statusEl) return;
      statusEl.textContent = message || '';
      if (message) {
        statusEl.setAttribute('role', 'status');
        statusEl.setAttribute('aria-live', 'polite');
      }
    });
  }

  function reflectButton() {
    safe(function () {
      if (!buttonEl) return;
      buttonEl.setAttribute('aria-pressed', state.listening ? 'true' : 'false');
      buttonEl.classList.toggle('is-listening', !!state.listening);
      buttonEl.classList.toggle('voice-unsupported', !state.supported);
      if (!state.supported) {
        buttonEl.setAttribute('aria-disabled', 'true');
        buttonEl.title = FALLBACK_MESSAGE;
      } else {
        buttonEl.removeAttribute('aria-disabled');
        buttonEl.title = state.listening
          ? 'Stop voice input'
          : 'Speak instead of typing (' + state.lang + ')';
      }
    });
  }

  function reportError(message, code) {
    state.lastError = message || null;
    state.lastErrorCode = code || null;
    if (message) setStatus(message);
    if (message && typeof callbacks.onError === 'function') {
      safe(function () { callbacks.onError(message, code || null); });
    }
    emitState();
  }

  function writeToTextarea(interimTranscript) {
    safe(function () {
      if (!textareaEl) return;
      var spoken = (finalTranscript + (interimTranscript || '')).trim();
      var prefix = baseText ? baseText.replace(/\s+$/, '') + (spoken ? ' ' : '') : '';
      textareaEl.value = prefix + spoken;
      // Let the checker / counters / framework listeners react as if typed.
      var evt;
      try {
        evt = new Event('input', { bubbles: true });
      } catch (e) {
        evt = document.createEvent('Event');
        evt.initEvent('input', true, false);
      }
      textareaEl.dispatchEvent(evt);
      // Keep the newest words in view.
      safe(function () {
        textareaEl.scrollTop = textareaEl.scrollHeight;
      });
    });
  }

  /* ------------------------------------------------------------------ */
  /* Recognition lifecycle                                               */
  /* ------------------------------------------------------------------ */

  function buildRecognition() {
    var Ctor = getRecognitionCtor();
    if (!Ctor) return null;
    return safe(function () {
      var rec = new Ctor();
      rec.lang = state.lang;
      rec.interimResults = true;   // live words into the textarea
      rec.continuous = true;       // keep going across pauses in a long message
      rec.maxAlternatives = 1;

      rec.onstart = function () {
        state.listening = true;
        state.lastError = null;
        state.lastErrorCode = null;
        setStatus('Listening… speak now. Tap the mic again to stop.');
        reflectButton();
        emitState();
      };

      rec.onresult = function (event) {
        safe(function () {
          var interim = '';
          for (var i = event.resultIndex; i < event.results.length; i++) {
            var result = event.results[i];
            var transcript = result && result[0] ? result[0].transcript : '';
            if (result && result.isFinal) {
              finalTranscript += transcript;
            } else {
              interim += transcript;
            }
          }
          writeToTextarea(interim);
          if (typeof callbacks.onResult === 'function') {
            safe(function () {
              callbacks.onResult({
                finalTranscript: finalTranscript.trim(),
                interimTranscript: interim.trim(),
                value: textareaEl ? textareaEl.value : ''
              });
            });
          }
        });
      };

      rec.onerror = function (event) {
        safe(function () {
          var code = (event && event.error) || 'unknown';

          // en-IN unavailable on this device/browser → one automatic
          // retry in hi-IN (Hindi), which also handles Hinglish speech.
          if (
            code === 'language-not-supported' &&
            state.lang === PRIMARY_LANG &&
            !triedFallbackLang &&
            wantListening
          ) {
            triedFallbackLang = true;
            state.lang = FALLBACK_LANG;
            setStatus('Switching voice language to Hindi (hi-IN)…');
            restartRecognition();
            emitState();
            return;
          }

          if (code === 'aborted' && !wantListening) return; // normal stop

          // Anything else ends the session; user can tap to retry.
          wantListening = false;
          state.listening = false;
          var message =
            ERROR_MESSAGES[code] ||
            'Voice input stopped (' + code + '). Type or paste instead.';
          if (message) reportError(message, code);
          reflectButton();
          emitState();
        });
      };

      rec.onend = function () {
        safe(function () {
          state.listening = false;
          // Browsers end continuous sessions on long silence. If the user
          // still wants to dictate, quietly resume (bounded: only while
          // wantListening, and any hard error above clears it first).
          if (wantListening) {
            restartRecognition();
            return;
          }
          if (!state.lastError) setStatus('');
          reflectButton();
          emitState();
        });
      };

      return rec;
    }, null);
  }

  function restartRecognition() {
    // Fresh instance each (re)start: reusing one after error/end is the
    // classic source of InvalidStateError across Chrome/Android WebViews.
    recognition = buildRecognition();
    if (!recognition) {
      wantListening = false;
      state.listening = false;
      reportError(FALLBACK_MESSAGE, 'not-supported');
      reflectButton();
      return false;
    }
    return safe(function () {
      recognition.start();
      return true;
    }, false);
  }

  /* ------------------------------------------------------------------ */
  /* Public API                                                          */
  /* ------------------------------------------------------------------ */

  function init(options) {
    return safe(function () {
      var opts = options || {};

      textareaEl = resolveElement(opts.textarea, TEXTAREA_SELECTORS) || textareaEl;
      buttonEl = resolveElement(opts.button, BUTTON_SELECTORS) || buttonEl;
      statusEl = resolveElement(opts.status, STATUS_SELECTORS) || statusEl;

      if (opts.lang === PRIMARY_LANG || opts.lang === FALLBACK_LANG) {
        state.lang = opts.lang;
      }
      if (typeof opts.onStateChange === 'function') callbacks.onStateChange = opts.onStateChange;
      if (typeof opts.onError === 'function') callbacks.onError = opts.onError;
      if (typeof opts.onResult === 'function') callbacks.onResult = opts.onResult;

      state.supported = !!getRecognitionCtor();
      initialised = true;

      if (buttonEl && !buttonBound) {
        buttonBound = true;
        buttonEl.addEventListener('click', function (event) {
          safe(function () {
            if (event) event.preventDefault();
            toggle();
          });
        });
      }

      if (!state.supported) {
        // Exact fallback copy — shown, never thrown.
        setStatus(FALLBACK_MESSAGE);
        state.lastError = FALLBACK_MESSAGE;
        state.lastErrorCode = 'not-supported';
      }

      reflectButton();
      emitState();
      return snapshot();
    }, snapshot());
  }

  function start() {
    return safe(function () {
      if (!initialised) init();
      if (!state.supported) {
        reportError(FALLBACK_MESSAGE, 'not-supported');
        reflectButton();
        return false;
      }
      if (state.listening || wantListening) return true; // already on

      // Preserve whatever the user already typed/pasted; dictation appends.
      baseText = textareaEl ? String(textareaEl.value || '') : '';
      finalTranscript = '';
      triedFallbackLang = state.lang === FALLBACK_LANG;
      wantListening = true;
      state.lastError = null;
      state.lastErrorCode = null;

      var ok = restartRecognition();
      if (!ok) {
        wantListening = false;
        state.listening = false;
        reportError(FALLBACK_MESSAGE, 'not-supported');
        reflectButton();
        return false;
      }
      if (textareaEl) safe(function () { textareaEl.focus(); });
      return true;
    }, false);
  }

  function stop() {
    return safe(function () {
      wantListening = false;
      if (recognition) {
        // stop() flushes a final result; abort() would discard it.
        safe(function () { recognition.stop(); });
      }
      state.listening = false;
      setStatus('');
      reflectButton();
      emitState();
      return true;
    }, false);
  }

  function toggle() {
    return safe(function () {
      return state.listening || wantListening ? stop() : start();
    }, false);
  }

  function setLanguage(lang) {
    return safe(function () {
      if (lang !== PRIMARY_LANG && lang !== FALLBACK_LANG) return false;
      var wasListening = wantListening;
      if (wasListening) stop();
      state.lang = lang;
      reflectButton();
      emitState();
      if (wasListening) {
        // Keep already-dictated text: it becomes the new base.
        return start();
      }
      return true;
    }, false);
  }

  function destroy() {
    return safe(function () {
      stop();
      recognition = null;
      initialised = false;
      // Note: the button click listener is left bound but toggle() will
      // re-init lazily; call init() again to reconfigure after destroy().
      return true;
    }, false);
  }

  var api = {
    init: init,
    start: start,
    stop: stop,
    toggle: toggle,
    setLanguage: setLanguage,
    destroy: destroy,
    isSupported: function () { return !!getRecognitionCtor(); },
    isListening: function () { return !!state.listening; },
    getState: snapshot,
    FALLBACK_MESSAGE: FALLBACK_MESSAGE,
    PRIMARY_LANG: PRIMARY_LANG,
    FALLBACK_LANG: FALLBACK_LANG
  };

  safe(function () {
    global.ScamRadarVoiceInput = api;
    if (typeof module !== 'undefined' && module.exports) {
      module.exports = api;
    }
  });

  // Auto-init when the page already has a mic button (no-op otherwise,
  // and init() can still be called manually afterwards to reconfigure).
  safe(function () {
    function autoInit() {
      safe(function () {
        if (resolveElement(null, BUTTON_SELECTORS)) init();
      });
    }
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', autoInit);
    } else {
      autoInit();
    }
  });
})(typeof window !== 'undefined' ? window : this);

/* ===== lane05.js ===== */
/* ScamRadar India · Lane 05/12 · "What happened to you?" Wizard
   Self-contained, zero dependencies. Auto-inits every [data-scam-wizard].
   Manual use: window.initScamWizard(rootElement)
   Result includes a Listen-friendly plain-text plan (short sentences,
   numbers spelled for speech) + optional speechSynthesis playback. */
(function () {
  "use strict";

  var QUESTIONS = [
    {
      id: "money",
      q: "Did you send money?",
      hint: "UPI, bank transfer, card payment, gift cards, or cash handed to someone.",
      options: [
        { value: "yes", label: "Yes, money is gone", sub: "A payment left my account or I handed over cash." },
        { value: "pending", label: "I started a payment, not sure it went", sub: "It shows processing, or I am not sure." },
        { value: "no", label: "No money sent", sub: "I stopped before paying." }
      ]
    },
    {
      id: "otp",
      q: "Did you share an OTP, PIN, password, or card details?",
      hint: "On a call, on a website, on WhatsApp — anywhere. Banks never ask for these.",
      options: [
        { value: "yes", label: "Yes, I shared it", sub: "OTP, UPI PIN, password, CVV, or full card number." },
        { value: "no", label: "No, I shared nothing", sub: "They asked, but I did not tell." }
      ]
    },
    {
      id: "app",
      q: "Did you install an app they sent, or share your screen?",
      hint: "For example AnyDesk, TeamViewer, a screen-sharing app, or an APK file from a link.",
      options: [
        { value: "yes", label: "Yes, app installed / screen shared", sub: "They could see or control my phone." },
        { value: "no", label: "No app, no screen sharing", sub: "I did not install anything for them." }
      ]
    },
    {
      id: "threat",
      q: "Was it a threatening call — police, court, arrest, or account freeze?",
      hint: "Including \"digital arrest\" video calls and calls saying a parcel or case is in your name.",
      options: [
        { value: "yes", label: "Yes, they threatened me", sub: "Arrest, FIR, freeze, or \"do not disconnect\" pressure." },
        { value: "no", label: "No threats", sub: "It was an offer, prize, job, refund, or investment pitch." }
      ]
    },
    {
      id: "link",
      q: "Did you click a link or download a file they sent?",
      hint: "SMS, WhatsApp, email, or social media link — even if nothing seemed to happen.",
      options: [
        { value: "entered", label: "Yes, and I entered details there", sub: "Login, bank details, or personal information." },
        { value: "clicked", label: "Yes, I only clicked / downloaded", sub: "I did not type any details." },
        { value: "no", label: "No link clicked", sub: "I did not open anything they sent." }
      ]
    }
  ];

  /* ---------- Exact action plan builder ---------- */
  function buildPlan(a) {
    var steps = [], listen = [], level, headline;

    var moneyGone = a.money === "yes" || a.money === "pending";
    var exposed = a.otp === "yes" || a.app === "yes" || a.link === "entered";

    if (moneyGone || exposed) level = "high";
    else if (a.threat === "yes" || a.link === "clicked") level = "mid";
    else level = "low";

    headline = level === "high"
      ? "Act now — the first hour matters most."
      : level === "mid"
        ? "You are probably safe. Lock things down today."
        : "Good — you stopped in time. Do these 3 things.";

    if (moneyGone) {
      steps.push({ t: "Call 1930 right now — before anything else.",
        d: "1930 is the National Cyber Crime Helpline (free, 24×7). Money reported in the first hour — the \"golden hour\" — has the best chance of being frozen before the scammer moves it. Keep your transaction ID / UTR number ready." });
      listen.push("Step one. Call one nine three zero right now. This is the National Cyber Crime Helpline. It is free and open day and night. Tell them the amount and the transaction number.");
      steps.push({ t: "Call your bank and ask for a freeze + dispute.",
        d: "Use the number on the back of your card or the official bank app — never a number the caller gave you. Ask them to freeze the transaction, block UPI/card if needed, and give you a complaint reference number." });
      listen.push("Step two. Call your bank. Use the number on your card. Ask them to freeze the payment and give you a complaint number.");
      steps.push({ t: "File the report at cybercrime.gov.in today.",
        d: "Choose \"Report Cyber Crime\" → financial fraud. Upload screenshots, the transaction ID, and the scammer's number/UPI ID. Save the acknowledgement number." });
      listen.push("Step three. File a report on cybercrime dot gov dot in today. Upload your screenshots and save the acknowledgement number.");
    }

    if (a.otp === "yes") {
      steps.push({ t: "Change every secret you shared — from a safe device.",
        d: "Change your UPI PIN, net-banking password, and card PIN now. If you shared card details, ask the bank to block and re-issue the card. Turn on transaction alerts if they are off." });
      listen.push("Change your U. P. I. pin and bank password now. If you shared card details, ask the bank to block the card and send a new one.");
      steps.push({ t: "Check your last 7 days of transactions.",
        d: "Look for small test debits (₹1–₹10) you do not recognise — scammers test before a big debit. Report anything unknown to the bank and on 1930." });
      listen.push("Check your bank statement for the last seven days. Report any payment you do not recognise.");
    }

    if (a.app === "yes") {
      steps.push({ t: "Disconnect that phone from the internet, then uninstall the app.",
        d: "Turn on airplane mode first. Uninstall the app they made you install, and remove its Accessibility / device-admin permission in Settings. Do not open your banking apps on that phone until this is done." });
      listen.push("Turn on airplane mode on that phone. Then uninstall the app they made you install. Do not open banking apps on that phone until this is done.");
      steps.push({ t: "Change banking passwords from a different, clean device.",
        d: "While screen-sharing, they may have seen your PIN or OTPs. Change passwords from another phone or computer, then run a full scan with Play Protect (Android) and update the phone." });
      listen.push("Change your banking passwords from a different phone or computer. Then run a full security scan.");
    }

    if (a.threat === "yes") {
      steps.push({ t: "Hang up. There is no such thing as \"digital arrest\".",
        d: "Real police never arrest on a video call, never ask you to stay on camera, and never ask for money to \"clear your name\". If they call again, disconnect and block the number." });
      listen.push("Hang up. There is no such thing as digital arrest. Real police never ask for money on a call.");
      steps.push({ t: "Tell one family member and report the number.",
        d: "Scammers rely on secrecy and fear. Tell family today, save the call recording/screenshots, and report the number on 1930 or at cybercrime.gov.in. If you feel unsafe, call 112." });
      listen.push("Tell one family member today. Save the screenshots. Report the number on one nine three zero. If you feel unsafe, call one one two.");
    }

    if (a.link === "entered") {
      steps.push({ t: "Change the password you entered — everywhere you reused it.",
        d: "Change it on the real app/website (typed by you, not from the link), turn on two-step verification, and sign out other sessions. Watch for password-reset emails you did not ask for." });
      listen.push("Change the password you entered on that page. Turn on two step verification. Watch for reset emails you did not ask for.");
    } else if (a.link === "clicked") {
      steps.push({ t: "Close the page, delete the file, run a scan.",
        d: "Do not enter anything on that page. Delete any downloaded file without opening it, clear the browser tab, and run Play Protect / your antivirus scan. If the phone starts behaving strangely, get it checked before banking on it." });
      listen.push("Close that page. Delete the downloaded file without opening it. Run a security scan on your phone.");
    }

    if (!moneyGone && !exposed && a.threat !== "yes" && a.link !== "clicked") {
      steps.push({ t: "Block and report the number / account.",
        d: "Block on WhatsApp/calls, report spam in your SMS app, and report the number at sancharsaathi.gov.in (Chakshu) so it can be disconnected." });
      listen.push("Block the number. Report it on Sanchar Saathi dot gov dot in, so it can be disconnected.");
      steps.push({ t: "Keep the evidence, warn your family.",
        d: "Screenshot the message with the number visible. Send it to family with one line: \"This is a scam — do not click, do not pay.\" Your warning may save someone else." });
      listen.push("Take a screenshot with the number visible. Send it to your family and warn them not to click or pay.");
    }

    /* Always-last step */
    steps.push({ t: "Never pay anyone who promises to recover your money.",
      d: "\"Recovery agents\", fake cyber-cell officers, and refund callers asking for a fee or OTP are the second scam. Genuine help — 1930, your bank, cybercrime.gov.in — is always free." });
    listen.push("Last and most important. Never pay anyone who promises to recover your money. Real help is always free.");

    var listenText = headline + " " + listen.join(" ");
    return { level: level, headline: headline, steps: steps, listenText: listenText };
  }

  /* ---------- Wizard engine ---------- */
  function initScamWizard(root) {
    if (!root || root.dataset.wizReady) return;
    root.dataset.wizReady = "1";

    var body = root.querySelector("[data-wiz-body]");
    var live = root.querySelector("[data-wiz-live]");
    var bar = root.querySelector("[data-wiz-bar]");
    var fill = root.querySelector("[data-wiz-fill]");
    var stepEl = root.querySelector("[data-wiz-step]");
    var answers = {}, index = 0, selected = null;

    function announce(msg) { live.textContent = ""; setTimeout(function () { live.textContent = msg; }, 30); }
    function esc(s) { return s.replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }

    function renderQuestion(focus) {
      var q = QUESTIONS[index];
      selected = answers[q.id] || null;
      bar.setAttribute("aria-valuenow", String(index));
      fill.style.width = (index / QUESTIONS.length * 100) + "%";
      stepEl.textContent = "Question " + (index + 1) + " of " + QUESTIONS.length;

      body.innerHTML =
        '<p class="sr-wiz__q" id="srWizQ" tabindex="-1">' + esc(q.q) + "</p>" +
        '<p class="sr-wiz__hint">' + esc(q.hint) + "</p>" +
        '<div class="sr-wiz__options" role="radiogroup" aria-labelledby="srWizQ">' +
          q.options.map(function (o) {
            return '<button type="button" class="sr-wiz__opt" role="radio" data-value="' + o.value + '"' +
              ' aria-checked="' + (selected === o.value) + '">' +
              '<span class="sr-wiz__dot" aria-hidden="true"></span>' +
              "<span><strong>" + esc(o.label) + "</strong><span>" + esc(o.sub) + "</span></span></button>";
          }).join("") +
        "</div>" +
        '<div class="sr-wiz__nav">' +
          (index > 0 ? '<button type="button" class="sr-wiz__btn" data-wiz-back>← Back</button>' : "") +
          '<button type="button" class="sr-wiz__btn sr-wiz__btn--primary" data-wiz-next' +
            (selected ? "" : " disabled") + ">" +
            (index === QUESTIONS.length - 1 ? "Show my action plan" : "Next") + "</button>" +
        "</div>";

      var opts = body.querySelectorAll(".sr-wiz__opt");
      var nextBtn = body.querySelector("[data-wiz-next]");
      opts.forEach(function (btn) {
        btn.addEventListener("click", function () {
          selected = btn.dataset.value;
          opts.forEach(function (b) { b.setAttribute("aria-checked", String(b === btn)); });
          nextBtn.disabled = false;
        });
        btn.addEventListener("dblclick", function () { nextBtn.click(); });
      });
      nextBtn.addEventListener("click", function () {
        if (!selected) return;
        answers[q.id] = selected;
        if (index < QUESTIONS.length - 1) { index++; renderQuestion(true); }
        else renderResult();
      });
      var back = body.querySelector("[data-wiz-back]");
      if (back) back.addEventListener("click", function () { index--; renderQuestion(true); });

      announce("Question " + (index + 1) + " of " + QUESTIONS.length + ". " + q.q);
      if (focus) body.querySelector("#srWizQ").focus({ preventScroll: true });
    }

    function renderResult() {
      var plan = buildPlan(answers);
      bar.setAttribute("aria-valuenow", String(QUESTIONS.length));
      fill.style.width = "100%";
      stepEl.textContent = "Your action plan";

      var badge = plan.level === "high" ? "Urgent — act now"
                : plan.level === "mid" ? "Caution — lock it down" : "Low risk — stay alert";

      body.innerHTML =
        '<div class="sr-wiz__result">' +
          '<span class="sr-wiz__badge sr-wiz__badge--' + plan.level + '">' + badge + "</span>" +
          '<p class="sr-wiz__q" tabindex="-1" data-wiz-result-title>' + esc(plan.headline) + "</p>" +
          '<p class="sr-wiz__hint">Do these in order. Tick each one off before moving to the next.</p>' +
          '<ol class="sr-wiz__plan">' + plan.steps.map(function (s) {
            return "<li><div><strong>" + esc(s.t) + "</strong><span>" + esc(s.d) + "</span></div></li>";
          }).join("") + "</ol>" +
          '<div class="sr-wiz__listen">' +
            "<p><strong>Listen to this plan</strong> — or read it aloud to a family member:</p>" +
            '<p data-wiz-listen-text>' + esc(plan.listenText) + "</p>" +
            '<div class="sr-wiz__nav">' +
              '<button type="button" class="sr-wiz__btn sr-wiz__btn--primary" data-wiz-speak>▶ Listen</button>' +
              '<button type="button" class="sr-wiz__btn" data-wiz-copy>Copy plan text</button>' +
            "</div>" +
          "</div>" +
          '<div class="sr-wiz__nav">' +
            '<a class="sr-wiz__btn sr-wiz__btn--primary" href="tel:1930" style="text-decoration:none">Call 1930</a>' +
            '<button type="button" class="sr-wiz__btn" data-wiz-restart>↺ Start again</button>' +
          "</div>" +
        "</div>";

      announce("Your action plan is ready. " + plan.listenText);
      body.querySelector("[data-wiz-result-title]").focus({ preventScroll: true });

      var speakBtn = body.querySelector("[data-wiz-speak]");
      speakBtn.addEventListener("click", function () {
        if (!("speechSynthesis" in window)) { announce("Listening is not supported on this device. Please read the plan text."); return; }
        if (window.speechSynthesis.speaking) {
          window.speechSynthesis.cancel(); speakBtn.textContent = "▶ Listen"; return;
        }
        var u = new SpeechSynthesisUtterance(plan.listenText);
        u.lang = "en-IN"; u.rate = 0.95;
        u.onend = u.onerror = function () { speakBtn.textContent = "▶ Listen"; };
        speakBtn.textContent = "■ Stop";
        window.speechSynthesis.speak(u);
      });

      body.querySelector("[data-wiz-copy]").addEventListener("click", function (e) {
        var done = function () { e.target.textContent = "Copied ✓"; announce("Plan text copied."); };
        if (navigator.clipboard && navigator.clipboard.writeText)
          navigator.clipboard.writeText(plan.listenText).then(done, done);
        else done();
      });

      body.querySelector("[data-wiz-restart]").addEventListener("click", function () {
        if ("speechSynthesis" in window) window.speechSynthesis.cancel();
        answers = {}; index = 0; selected = null;
        renderQuestion(true);
        announce("Wizard restarted. Question 1 of " + QUESTIONS.length + ".");
      });
    }

    renderQuestion(false);
    return { restart: function () { answers = {}; index = 0; renderQuestion(false); } };
  }

  window.initScamWizard = initScamWizard;
  window.ScamWizard = { init: initScamWizard, buildPlan: buildPlan, questions: QUESTIONS };

  function autoInit() {
    document.querySelectorAll("[data-scam-wizard]").forEach(initScamWizard);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", autoInit);
  else autoInit();
})();

/* ===== lane06.js ===== */
/* ScamRadar India — Lane 06: Complaint generator
   Privacy: runs 100% in the browser. No network calls, no storage,
   nothing is submitted anywhere. The user copies the text themselves. */
(function () {
  "use strict";

  var form = document.getElementById("complaintForm");
  if (!form) return;

  var amountEl = document.getElementById("amount");
  var dateEl = document.getElementById("date");
  var methodEl = document.getElementById("method");
  var txnEl = document.getElementById("txnId");
  var storyEl = document.getElementById("story");
  var outputEl = document.getElementById("output");
  var textEl = document.getElementById("complaintText");
  var copyBtn = document.getElementById("copyBtn");
  var copyStatus = document.getElementById("copyStatus");
  var clearBtn = document.getElementById("clearBtn");

  // Default the date to today (local), cap it at today.
  function todayISO() {
    var d = new Date();
    var m = String(d.getMonth() + 1).padStart(2, "0");
    var day = String(d.getDate()).padStart(2, "0");
    return d.getFullYear() + "-" + m + "-" + day;
  }
  dateEl.max = todayISO();
  if (!dateEl.value) dateEl.value = todayISO();

  function showMsg(id, show) {
    var el = document.getElementById(id);
    if (el) el.classList.toggle("show", !!show);
  }

  // Gentle validation: highlight what's missing, never block with alerts.
  function validate() {
    var ok = true;
    var amountRaw = amountEl.value.trim();
    var amountOk = amountRaw !== "" && !isNaN(Number(amountRaw)) && Number(amountRaw) >= 0;
    showMsg("amountMsg", !amountOk);
    if (!amountOk) ok = false;

    var dateOk = !!dateEl.value;
    showMsg("dateMsg", !dateOk);
    if (!dateOk) ok = false;

    var methodOk = !!methodEl.value;
    showMsg("methodMsg", !methodOk);
    if (!methodOk) ok = false;

    var storyOk = storyEl.value.trim().length >= 10;
    showMsg("storyMsg", !storyOk);
    if (!storyOk) ok = false;

    return ok;
  }

  // Clear a field's gentle message as soon as the user fixes it.
  [["amount", "amountMsg"], ["date", "dateMsg"], ["method", "methodMsg"], ["story", "storyMsg"]]
    .forEach(function (pair) {
      document.getElementById(pair[0]).addEventListener("input", function () {
        showMsg(pair[1], false);
      });
    });

  function formatINR(n) {
    return "Rs. " + Number(n).toLocaleString("en-IN", {
      minimumFractionDigits: Number(n) % 1 ? 2 : 0,
      maximumFractionDigits: 2
    });
  }

  function formatDate(iso) {
    var parts = iso.split("-");
    if (parts.length !== 3) return iso;
    var d = new Date(Number(parts[0]), Number(parts[1]) - 1, Number(parts[2]));
    return d.toLocaleDateString("en-IN", { day: "numeric", month: "long", year: "numeric" });
  }

  function buildComplaint() {
    var amount = Number(amountEl.value);
    var date = formatDate(dateEl.value);
    var method = methodEl.value;
    var txn = txnEl.value.trim();
    var story = storyEl.value.trim().replace(/\s+/g, " ");

    var methodPhrase = {
      "UPI": "through UPI",
      "bank transfer": "through a bank transfer (NEFT/IMPS/RTGS)",
      "card": "through my debit/credit card",
      "other": "through an online payment method"
    }[method] || "through an online payment";

    var lines = [];
    lines.push("Subject: Complaint regarding online financial fraud of " + formatINR(amount) + " on " + date);
    lines.push("");
    lines.push("Respected Sir/Madam,");
    lines.push("");
    if (amount > 0) {
      lines.push("I wish to report an online financial fraud in which I lost " + formatINR(amount) +
        " on " + date + ". The amount was transferred " + methodPhrase + ".");
    } else {
      lines.push("I wish to report an attempted online financial fraud that took place on " + date +
        ". No amount was finally debited from my account, but I am reporting it so that action can be taken.");
    }
    lines.push("");
    lines.push("What happened: " + story);
    lines.push("");
    lines.push("Transaction details:");
    lines.push("- Date of incident: " + date);
    lines.push("- Amount involved: " + formatINR(amount));
    lines.push("- Payment method: " + (method === "other" ? "Other / not sure" : method));
    if (txn) lines.push("- Transaction ID / UTR / reference number: " + txn);
    lines.push("");
    lines.push("I request you to kindly register my complaint, help freeze/block the fraudulent transaction and the beneficiary account at the earliest, and assist me in recovering my money. I have preserved the relevant screenshots, messages and bank records and can provide them whenever required.");
    lines.push("");
    lines.push("I am filing this complaint through the National Cyber Crime Reporting Portal (cybercrime.gov.in) / helpline 1930 and request an acknowledgement number for my records.");
    lines.push("");
    lines.push("Thank you.");
    lines.push("");
    lines.push("Yours faithfully,");
    lines.push("[Your full name]");
    lines.push("[Your mobile number]");
    lines.push("[Your city and state]");

    return lines.join("\n");
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    copyStatus.textContent = "";
    if (!validate()) {
      var firstBad = form.querySelector(".field-msg.show");
      if (firstBad) {
        var field = firstBad.previousElementSibling;
        if (field && field.focus) field.focus();
      }
      return;
    }
    textEl.value = buildComplaint();
    textEl.removeAttribute("readonly"); // let the user tweak before copying
    outputEl.classList.add("show");
    outputEl.scrollIntoView({ behavior: "smooth", block: "start" });
  });

  copyBtn.addEventListener("click", function () {
    if (!textEl.value) return;
    function done() {
      copyStatus.textContent = "✓ Copied — now paste it at cybercrime.gov.in";
      copyBtn.textContent = "Copied ✓";
      setTimeout(function () { copyBtn.textContent = "Copy complaint"; }, 2500);
    }
    function fallback() {
      textEl.focus();
      textEl.select();
      try {
        document.execCommand("copy");
        done();
      } catch (err) {
        copyStatus.textContent = "Text selected — press Ctrl+C (or long-press → Copy) to copy it.";
      }
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(textEl.value).then(done, fallback);
    } else {
      fallback();
    }
  });

  clearBtn.addEventListener("click", function () {
    form.reset();
    dateEl.value = todayISO();
    ["amountMsg", "dateMsg", "methodMsg", "storyMsg"].forEach(function (id) { showMsg(id, false); });
    textEl.value = "";
    copyStatus.textContent = "";
    outputEl.classList.remove("show");
    amountEl.focus();
  });
})();


/* ===== 666x upgrade glue (leader) ===== */
(function(){
"use strict";
document.documentElement.classList.add("sr-js");
var mode="message", lastResult=null, lastText="";
var input=document.getElementById("checkerInput"), btn=document.getElementById("checkerBtn");
var label=document.getElementById("checkerLabel");
var placeholders={
 message:'Paste here — for example: "I am a CBI officer. A case is registered on your Aadhaar. Transfer your money to a safe account now, or you will be arrested."',
 link:"Paste the full link here — for example: http://sbi-kyc-verify.xyz/login",
 phoneupi:"Paste the phone number or UPI ID here — for example: 9876543210 or name@okbank"};
var labels={message:"Message or offer text",link:"Link to check",phoneupi:"Phone number or UPI ID"};
document.querySelectorAll(".sr-tab").forEach(function(tab){
 tab.addEventListener("click",function(){
  document.querySelectorAll(".sr-tab").forEach(function(t){t.setAttribute("aria-selected","false")});
  tab.setAttribute("aria-selected","true"); mode=tab.getAttribute("data-mode");
  label.textContent=labels[mode]; input.placeholder=placeholders[mode]; input.focus();
 });
});
var EXAMPLES={
 "digital-arrest":{mode:"message",text:"I am a CBI officer. A money-laundering case is registered on your Aadhaar and a digital arrest warrant has been issued. Stay on this video call, do not tell anyone, or the police will arrest you immediately. Transfer your money to a safe account now — your account will be frozen in 2 hours."},
 "fake-trading":{mode:"message",text:"Join our Telegram trading group! Daily sure-shot tips and guaranteed returns — double your money in 30 days, guaranteed. To withdraw your profit you must first pay the withdrawal tax. Join here: bit.ly/profit-group99 — last chance, seats are filling fast!"},
 "fake-kyc":{mode:"link",text:"http://sbi-kyc-verify.xyz/login"},
 "normal-alert":{mode:"message",text:"SBI Alert: Rs 500.00 has been debited from your account XX1234. For balance and statements visit the official website: https://sbi.co.in — The bank never asks for OTP or PIN. Do not share your OTP/PIN with anyone."}
};
document.querySelectorAll("[data-example]").forEach(function(b){
 b.addEventListener("click",function(){
  var ex=EXAMPLES[b.getAttribute("data-example")]; if(!ex) return;
  var tab=document.querySelector('.sr-tab[data-mode="'+ex.mode+'"]'); if(tab) tab.click();
  input.value=ex.text; runCheck();
 });
});
function esc(s){return String(s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
function render(result){
 lastResult=result;
 document.getElementById("resultEmpty").hidden=true;
 var body=document.getElementById("resultBody"); body.hidden=false;
 var score=Math.max(0,Math.min(100,Math.round(result.score||0)));
 document.getElementById("scoreValue").textContent=score;
 var fill=document.getElementById("scoreFill");
 var circ=2*Math.PI*36;
 fill.style.strokeDasharray=circ; fill.style.strokeDashoffset=circ*(1-score/100);
 fill.style.stroke=score>=70?"#B91C1C":score>=40?"#B45309":"#007A4D";
 var band=document.getElementById("resultBand");
 band.textContent=result.band+" — "+score+" out of 100";
 band.style.color=score>=70?"#B91C1C":score>=40?"#B45309":"#007A4D";
 document.getElementById("resultReasons").innerHTML=(result.reasons||[]).map(function(r){return "<li>"+esc(r)+"</li>"}).join("");
 var safe=result.safeSignals||[];
 document.getElementById("safeWrap").hidden=!safe.length;
 document.getElementById("resultSafe").innerHTML=safe.map(function(r){return "<li>"+esc(r)+"</li>"}).join("");
 document.getElementById("resultSteps").innerHTML=(result.nextSteps||[]).map(function(r){return "<li>"+esc(r)+"</li>"}).join("");
 var shareText="ScamRadar India check: "+result.band+" ("+score+"/100). "+(result.reasons&&result.reasons[0]?result.reasons[0]:"")+" Before you send money, check it: https://scamradar-india.vercel.app";
 document.getElementById("shareResult").href="https://wa.me/?text="+encodeURIComponent(shareText);
 body.scrollIntoView({behavior:"smooth",block:"nearest"});
}
function saveHistory(result){
 try{
  var key="scamradar.history", list=JSON.parse(localStorage.getItem(key)||"[]");
  list.unshift({score:Math.round(result.score),band:result.band,mode:mode,at:new Date().toISOString()});
  list=list.slice(0,5); localStorage.setItem(key,JSON.stringify(list)); renderHistory();
 }catch(e){}
}
function renderHistory(){
 try{
  var list=JSON.parse(localStorage.getItem("scamradar.history")||"[]");
  var box=document.getElementById("historyBox");
  box.hidden=!list.length;
  document.getElementById("historyList").innerHTML=list.map(function(h){
   return "<li><span>"+esc(h.band)+" · "+esc(h.mode)+"</span><strong>"+h.score+"/100</strong></li>"}).join("");
 }catch(e){}
}
document.getElementById("historyClear").addEventListener("click",function(){
 try{localStorage.removeItem("scamradar.history")}catch(e){} renderHistory();
});
function runCheck(){
 var text=input.value.trim();
 if(!text){ input.focus(); input.placeholder="Please paste something first — a message, link, phone number or UPI ID."; return; }
 lastText=text;
 var result=window.analyzeInput(text,mode);
 render(result); saveHistory(result);
 if(window.ScamVoice){ window.ScamVoice.speakCheckerResult({verdict:result.band,score:result.score,reasons:result.reasons,nextSteps:result.nextSteps}); }
}
btn.addEventListener("click",runCheck);
input.addEventListener("keydown",function(e){ if((e.ctrlKey||e.metaKey)&&e.key==="Enter") runCheck(); });
document.getElementById("copyResult").addEventListener("click",function(){
 if(!lastResult) return;
 var t="ScamRadar India: "+lastResult.band+" ("+Math.round(lastResult.score)+"/100)\n"+(lastResult.reasons||[]).join("\n")+"\nNext: "+(lastResult.nextSteps||[]).join(" ");
 if(navigator.clipboard) navigator.clipboard.writeText(t);
 this.textContent="Copied"; var b=this; setTimeout(function(){b.textContent="Copy result"},2000);
});
document.getElementById("listenResult").addEventListener("click",function(){
 if(lastResult&&window.ScamVoice) window.ScamVoice.speakCheckerResult({verdict:lastResult.band,score:lastResult.score,reasons:lastResult.reasons,nextSteps:lastResult.nextSteps},{force:true});
});
/* Voice toggle + stop + status */
var vToggle=document.getElementById("voiceToggle"), vStatus=document.getElementById("voiceStatus");
function syncVoice(){
 if(!window.ScamVoice) return;
 var on=window.ScamVoice.isEnabled();
 vToggle.textContent="Voice: "+(on?"ON":"OFF"); vToggle.setAttribute("aria-pressed",on?"true":"false");
}
vToggle.addEventListener("click",function(){ if(window.ScamVoice){window.ScamVoice.toggle(); syncVoice();} });
document.getElementById("voiceStop").addEventListener("click",function(){ if(window.ScamVoice) window.ScamVoice.stop(); });
if(window.ScamVoice){
 syncVoice();
 window.ScamVoice.onStateChange(function(s){
  vStatus.textContent=!s.supported?"Voice is not supported in this browser.":s.speaking?"Speaking…":"";
  syncVoice();
 });
}
/* Dictionary search/filter */
var search=document.getElementById("dictSearch"), cards=Array.prototype.slice.call(document.querySelectorAll(".dict-card")), filter="all";
function applyDict(){
 var q=(search.value||"").toLowerCase().trim(), shown=0;
 cards.forEach(function(c){
  var ok=(filter==="all"||c.getAttribute("data-category")===filter)&&(!q||c.getAttribute("data-search").indexOf(q)!==-1);
  c.hidden=!ok; if(ok) shown++;
 });
 document.getElementById("dictCount").textContent="Showing "+shown+" of "+cards.length+" entries";
 document.getElementById("dictEmpty").hidden=shown!==0;
}
search.addEventListener("input",applyDict);
document.querySelectorAll(".dict-chip").forEach(function(chip){
 chip.addEventListener("click",function(){
  document.querySelectorAll(".dict-chip").forEach(function(c){c.setAttribute("aria-pressed","false")});
  chip.setAttribute("aria-pressed","true"); filter=chip.getAttribute("data-filter"); applyDict();
 });
});
/* Checklist */
var flags=document.querySelectorAll(".redflag");
function updateChecklist(){
 var n=0; flags.forEach(function(f){if(f.checked)n++});
 var box=document.getElementById("checklistSummary");
 var title=document.getElementById("checklistSummaryTitle"), text=document.getElementById("checklistSummaryText");
 if(n===0){box.setAttribute("data-level","0");title.textContent="No red flags ticked yet";text.textContent="Tick the things happening to you above. Your result will appear here.";}
 else if(n<3){box.setAttribute("data-level","1");title.textContent=n+(n===1?" red flag":" red flags")+" — be careful";text.textContent="Slow down. Do not send money until you have verified through an official number or app you opened yourself.";}
 else{box.setAttribute("data-level","2");title.textContent=n+" red flags — STOP. Do not send money.";text.textContent="This matches known scam patterns. Hang up, tell your family, and if money already left, call 1930 immediately.";}
}
flags.forEach(function(f){f.addEventListener("change",updateChecklist)});
/* Parents mode */
var pToggle=document.getElementById("parentsToggle");
try{ if(localStorage.getItem("scamradar.parents")==="1"){document.documentElement.classList.add("sr-parents-mode");pToggle.textContent="Parents Mode: ON";pToggle.setAttribute("aria-pressed","true");} }catch(e){}
pToggle.addEventListener("click",function(){
 var on=document.documentElement.classList.toggle("sr-parents-mode");
 pToggle.textContent="Parents Mode: "+(on?"ON":"OFF"); pToggle.setAttribute("aria-pressed",on?"true":"false");
 try{localStorage.setItem("scamradar.parents",on?"1":"0")}catch(e){}
});
/* Copy link */
document.getElementById("copyLink").addEventListener("click",function(){
 var done=function(){document.getElementById("copyLinkStatus").textContent="Link copied."};
 if(navigator.clipboard) navigator.clipboard.writeText("https://scamradar-india.vercel.app").then(done,done); else done();
});
/* Animated counters */
var counters=document.querySelectorAll("[data-count]");
if("IntersectionObserver" in window && !window.matchMedia("(prefers-reduced-motion: reduce)").matches){
 var io=new IntersectionObserver(function(entries){
  entries.forEach(function(en){
   if(!en.isIntersecting) return; io.unobserve(en.target);
   var target=parseInt(en.target.getAttribute("data-count"),10), start=null;
   function step(ts){ if(!start)start=ts; var p=Math.min(1,(ts-start)/1400);
    var v=Math.round(target*(1-Math.pow(1-p,3)));
    en.target.textContent=en.target.getAttribute("data-format")==="in"?v.toLocaleString("en-IN"):v.toLocaleString("en-IN");
    if(p<1) requestAnimationFrame(step); }
   requestAnimationFrame(step);
  });
 },{threshold:.4});
 counters.forEach(function(c){io.observe(c)});
}
/* Scroll progress (JS fallback) */
var bar=document.querySelector(".sr-progress");
window.addEventListener("scroll",function(){
 var h=document.documentElement, max=h.scrollHeight-h.clientHeight;
 if(bar&&max>0) bar.style.setProperty("--sr-scroll",String(h.scrollTop/max));
},{passive:true});
/* Radar canvas sweep */
var canvas=document.getElementById("radarCanvas");
if(canvas&&canvas.getContext&&!window.matchMedia("(prefers-reduced-motion: reduce)").matches){
 var ctx=canvas.getContext("2d"), angle=0;
 (function draw(){
  ctx.clearRect(0,0,640,640);
  var grad=ctx.createConicGradient?ctx.createConicGradient(angle,320,320):null;
  if(grad){grad.addColorStop(0,"rgba(46,229,157,.28)");grad.addColorStop(.12,"rgba(46,229,157,0)");grad.addColorStop(1,"rgba(46,229,157,0)");
   ctx.fillStyle=grad;ctx.beginPath();ctx.moveTo(320,320);ctx.arc(320,320,318,0,Math.PI*2);ctx.fill();}
  angle+=0.008; requestAnimationFrame(draw);
 })();
}
renderHistory();
})();
