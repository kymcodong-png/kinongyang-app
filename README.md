# 祈農揚 AI 農業技術支援系統（v1.9.0-release 完整跨平台正式架構包）

開發委託單位：祈農揚有限公司（Ki Nong Yang Co., Ltd.）  
支援平台：Android / Apple iOS / Web PWA

## 專案目錄結構
* `frontend/index.html`：完整「農友/客戶端 App + 管理員權限後台」（預設後台帳密：`admin` / `kinongyang`）。
* `frontend/manifest.json`：PWA 行動裝置封裝設定檔。
* `backend/main.py`：Python FastAPI 後端核心 API（含 3 小時異常流量停權中介軟體、照片授權與獎勵天數核發 API、品牌排除過濾器）。
* `android_capacitor/`：支援 **Android** 與 **Apple iOS** 雙平台原生打包之 Capacitor 設定檔（`package.json`、`capacitor.config.json`）。
* `docs/CHANGELOG.md`：各版本更新內容與最佳化項目的完整行事曆檔案紀錄。

## 快速部署與打包說明
1. **網頁端與免寫程式封裝 APK**：將 `frontend/` 資料夾上傳至已登入的 Netlify 帳號取得 HTTPS 網址，即可透過 PWABuilder 或 WebIntoApp 轉出 Android `.apk`。
2. **原生 Android / Apple iOS 編譯**：進入 `android_capacitor/` 執行 `npm install`，再執行 `npm run init-android`（產出 Android Studio專案）或 `npm run init-ios`（於 macOS Xcode 編譯 iOS App）。
