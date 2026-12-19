# QR Price Tags

Android app (plus the same page on the web) for private price tags.

- Type **name, selling price, MRP, bought-for price** → get a QR.
- The QR holds only a fixed ID (`RTCQ2.XXXXXXXXXX`). **Editing never changes the QR**: no reprinting.
- Details are encrypted on the phone with the shop passcode before upload; the server and database only hold scrambled data.
- Only phones with the passcode can read tags. Wrong passcode → refused by the server.

## Parts
- `web/` – the app (Capacitor wraps it as the APK). `web/config.js` holds the server address.
- `api/index.py` – sync server (Vercel Python function). Uses Turso if `TURSO_DATABASE_URL` + `TURSO_AUTH_TOKEN` are set.
- `.github/workflows/android.yml` – builds the APK on every push and saves it on the `apk` branch.

The first passcode entered on any phone becomes the shop passcode.
