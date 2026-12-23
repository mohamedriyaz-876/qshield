# QShield Android Companion Starter

This folder contains the Kotlin starter implementation to get **system-wide phishing protection on Android** whenever you tap a link or browse in Chrome, Edge, Brave, Samsung Internet, or Firefox.

## Components
1. **`LinkCheckActivity.kt`**: Intercepts `http://` and `https://` links tapped from SMS, WhatsApp, email, or QR scanners *before* Chrome loads them. Displays a Good / Caution / Bad dialog with exact score.
2. **`ChromeUrlAccessibilityService.kt`**: Reads the active address bar URL in supported browsers and fires a high-priority notification whenever you visit a `SUSPICIOUS` or `MALICIOUS` URL.
3. **`AndroidManifest.xml`**: Declares the required intent filters and permissions.

## Setup in Android Studio
1. Create a new **Empty Activity** Kotlin project in Android Studio (minSdk 26 / Android 8.0+).
2. Copy `LinkCheckActivity.kt` and `ChromeUrlAccessibilityService.kt` into `app/src/main/java/com/qshield/guard/`.
3. Replace `https://YOUR_QSHIELD_SERVER/api/scan` with your deployed QShield HTTPS server URL (Render, Railway, Fly.io, VPS, or local tunnel).
4. Add `res/xml/accessibility_service_config.xml`:
   ```xml
   <accessibility-service xmlns:android="http://schemas.android.com/apk/res/android"
       android:accessibilityEventTypes="typeWindowContentChanged|typeViewTextChanged"
       android:accessibilityFeedbackType="feedbackGeneric"
       android:canRetrieveWindowContent="true"
       android:notificationTimeout="300"
       android:packageNames="com.android.chrome,com.brave.browser,com.microsoft.emmx,com.sec.android.app.sbrowser,org.mozilla.firefox" />
   ```
5. Build & install the APK on your phone.
6. Enable **Settings → Accessibility → QShield Guard** for live Chrome URL monitoring, and choose **QShield** when tapping links in SMS/WhatsApp.

> **Privacy note:** Only transmit the normalized hostname/URL over HTTPS to your own QShield instance. For production, switch to k-anonymity SHA-256 hash prefixes as described in `SPECIFICATION.md`.
