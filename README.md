# Entra ID Alert Monitor

輕量級、單容器架構的 Microsoft Entra ID 登入與敏感操作告警系統。支援自訂隱藏後台路徑、Client Secret 加密儲存（不可回讀）、金鑰到期提醒、Telegram Bot 與 Email 彙整通知。

## 架構與節省成本設計（為什麼不用 Azure Storage Queue？）

* **零額外雲端佇列費用**：使用容器內建 **SQLite (WAL 模式)** 作為去重快取與待發送彙整佇列（掛載 `/data` 持久化磁碟即可），不需額外購買 Azure Storage Queue、Service Bus 或 Redis。
* **兼顧速度、延遲與 API 限流**：
  * 預設每 **120 秒**輪詢一次 Graph API（每次僅 2~4 個請求，遠低於微軟限流閾值，且內建 `429 Retry-After` 退避）。
  * 每次查詢 **往前重疊回溯 15 分鐘**（`LOOKBACK_MINUTES=15`），完整涵蓋 Entra ID Log 約 2~5 分鐘的寫入延遲，不漏接任何紀錄。
  * 所有已處理事件以 `event_id` 寫入 `seen_events` 表進行去重，並自動清除超過 `RETENTION_HOURS`（預設 24 小時）的舊紀錄，資料庫體積永遠維持極小。
* **個別規則獨立彙整頻率**：命中規則的事件先寫入本機待發送表，Dispatcher 每 30 秒檢查一次，依照每條規則設定的 `digest_interval_minutes`（例如 `0` 分鐘即時發送，或 `10` 分鐘彙整成一封信）發送。

## 環境變數（不含任何敏感資訊於程式碼中）

| 變數名稱 | 說明 | 預設值 |
| :--- | :--- | :--- |
| `ADMIN_PATH` | 後台登入自訂路徑（根目錄 `/` 會回傳 404） | `/entra-admin` |
| `ADMIN_USERNAME` | 後台管理員帳號 | `admin` |
| `ADMIN_PASSWORD` | 後台管理員密碼（部署時務必自訂） | `ChangeMeNow!` |
| `APP_SECRET_KEY` | 用於加密 SQLite 內金鑰與簽署登入 Cookie 的隨機密鑰 | 隨機產生（建議固定設定） |
| `DB_PATH` | SQLite 資料庫路徑 | `/data/entra_alert.db` |
| `POLL_INTERVAL_SECONDS` | 輪詢間隔（秒） | `120` |
| `LOOKBACK_MINUTES` | 每次查詢往前回溯的時間窗（分鐘） | `15` |
| `RETENTION_HOURS` | 去重快取保留小時數 | `24` |

## Entra ID 與 Exchange Online 權限準備

1. **Entra ID 應用程式註冊 → API 權限**：
   * 新增 Microsoft Graph **應用程式權限（Application）**：`AuditLog.Read.All` 並完成管理員同意。
   * **不要**在 Entra ID 加入 `Mail.Send`。
2. **Exchange Online PowerShell（限縮單一信箱寄信）**：
   ```powershell
   Connect-ExchangeOnline
   New-ManagementScope -Name "EntraAlertMailboxScope" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'entra-alert@yourdomain.com'"
   New-ServicePrincipal -AppId "<Client_ID>" -ObjectId "<Enterprise_App_Object_ID>" -DisplayName "Entra ID Alert App"
   New-ManagementRoleAssignment -App "<Client_ID>" -Role "Application Mail.Send" -CustomResourceScope "EntraAlertMailboxScope"
   ```

## 快速啟動

```bash
cp .env.example .env
# 編輯 .env 設定 ADMIN_PATH, ADMIN_PASSWORD, APP_SECRET_KEY
docker compose up -d --build
```

啟動後訪問 `http://localhost:8000<你的ADMIN_PATH>` 登入設定即可（訪問 `http://localhost:8000/` 會直接回傳 `404`）。

## 自訂通知信底部 Logo（選用）

通知信頁尾支援內嵌（CID）公司 Logo，程式會依序自動尋找以下路徑的 `logo.png`（若皆不存在則僅顯示純文字頁尾）：

1. **持久化資料目錄（推薦，不需將 Logo 放進 Git Repo）**：與 `DB_PATH` 同目錄下的 `logo.png`（Docker 預設為 **`/data/logo.png`**）。
   ```bash
   # 將本機的 logo.png 直接複製進執行中的容器 /data 目錄（立即生效，不需重啟）
   docker cp logo.png entra-id-alert:/data/logo.png
   ```
2. **專案內建靜態路徑**：若希望隨映像檔一起打包，也可將圖片放至專案的 **`app/static/logo.png`**。
