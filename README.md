# ScamRadar India

**Paisa bhejne se pehle, check karo.**

ScamRadar India ek free anti-scam checker hai India ke liye. Koi unknown number, UPI ID, link ya message suspicious lage to paisa bhejne se pehle yahan check karo — checker risk signals dikhata hai aur batata hai ki aage kya karna chahiye.

Live site: https://scamradar-india.vercel.app

## Features

- **Number / UPI / link / message checker** — input paste karo, turant risk result pao (low / medium / high risk signals ke saath).
- **Red-flag samjho** — result sirf score nahi deta; kaun-kaun se scam signals mile, woh plain Roman Hindi me samjhata hai.
- **Kya karna chahiye** — har result ke saath clear next steps: paisa roko, official number par khud call karo, report kahan karna hai.
- **Common scam patterns** — India me chal rahe aam fraud tarike (fake KYC, OTP fraud, fake job/task scam, courier/customs scam, investment scam) simple bhasha me.
- **Bilkul free, koi signup nahi** — account, OTP, payment kuch nahi chahiye.

## Checker kaise kaam karta hai

- Checker **heuristic-based** hai: known scam patterns, suspicious shabdon/phrases, link structure, number/UPI format jaise signals ko rules se match karke risk estimate deta hai.
- **Sab kuch aapke browser me hota hai.** Jo number, UPI ID ya message aap paste karte ho, woh kisi server par nahi bheja jata aur kahin store nahi hota.
- Ye koi official database lookup nahi hai — result ek **risk estimate** hai, final sach nahi. "Low risk" ka matlab ye nahi ki saamne wala pakka genuine hai, aur "high risk" ka matlab ye nahi ki woh pakka fraud hai. Apni samajh hamesha use karo.

## Disclaimer

- ScamRadar India **koi sarkari (government) service nahi hai** aur kisi bank, police ya government department se affiliated nahi hai.
- Ye tool sirf jaankari aur savdhani ke liye hai. **Paisa recovery ki koi guarantee nahi hai** — fraud ho jaye to turant apne bank ko call karo aur cybercrime.gov.in par report karo, ya 1930 helpline par call karo.
- Kisi bhi haal me apna OTP, PIN, CVV ya password kisi ke saath share mat karo — bank ya sarkari adhikari ye kabhi nahi maangte.

## Local run

Koi build step nahi hai — static site hai (HTML + CSS + JS, zero dependency).

```bash
git clone https://github.com/hexray1/scamradar-india.git
cd scamradar-india
python3 -m http.server 8000
# browser me kholo: http://localhost:8000
```

Ya seedha `index.html` browser me khol lo.

## Related

- **MandateCheck** — AI agents ke liye permission layer: https://mandatecheck-nine.vercel.app
