# RZ SHADOW GAMER — Real Vercel Key Website

## Files Included
- `index.html` — Main public key generator website (no Settings icon, hidden footer `Admin` lock link, 12H validity, anti-bypass timer + session check)
- `api/auth.js` — Real server-side Admin Login API (uses Vercel Environment Variables)
- `api/key.js` — Real server-side Key Generator API (generates signed keys)
- `vercel.json` — Vercel hosting config

## GitHub + Vercel Deploy Steps (₹0 Free)
1. Unzip this folder.
2. Create a new **GitHub repository** and upload all files (`index.html`, `vercel.json`, and the `api/` folder).
3. Open **Vercel** → **Add New Project** → Import your GitHub repo.
4. Before or after clicking Deploy, go to **Project Settings → Environment Variables** and add:
   - `ADMIN_USER` = `rzshadowgamer`
   - `ADMIN_PASS` = your strong password (recommended to change from what was shared in chat!)
   - `KEY_SECRET` = any random long secret text (for key signing)
5. Redeploy once. Open `https://your-site.vercel.app/#admin` to log into the Admin Panel and add your `vplink.in` + Instagram links!
6. In `vplink.in`, shorten `https://your-site.vercel.app/?unlocked=1` as your destination URL.
