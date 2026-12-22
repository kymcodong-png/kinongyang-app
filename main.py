import re
import time
import hashlib
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List, Set
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(title="祈農揚 AI 農業技術支援系統 API", version="2.9.4-release")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Hard Guardrail: Strictly block any mention or recommendation of Guang Wei Long
FORBIDDEN_PATTERNS = [re.compile(r"廣威隆", re.IGNORECASE), re.compile(r"Guang\s*Wei\s*Long", re.IGNORECASE)]

def enforce_brand_guardrail(text: str) -> str:
    cleaned = text
    for pat in FORBIDDEN_PATTERNS:
        cleaned = pat.sub("[FILTERED]", cleaned)
    return cleaned

SYSTEM_CONFIG = {
    "latest_required_version": "2.9.4",
    "paid_billing_period_active": False,
    "announcement": "歡迎使用祈農揚 v2.9.4！病蟲害診斷完整解析病原／害蟲成因與徵狀，並優先提供營養調整降低染病率方案。",
    "supported_languages": ["zh-TW", "en"],
    "supported_platforms": ["android", "ios", "web"],
    "role_quotas_per_min": {
        "tester": 20,
        "farmer": 15,
        "dealer": 15,
        "public": 10,
        "other": 10
    },
    "suspension_minutes": 180,
    "pricing": {"TW": "NT$60/月", "OVERSEAS": "US$2/月"},
    "consultant_contact": {"TW": {"name": "翁崇哲", "phone": "0922049032"}, "OVERSEAS": {"email": "flynewmansamantha@gmail.com"}}, "custom_service_policy": "正式收費期僅開放給付費會員；依內容需求不同可能需額外付費，待確認同意報價並完成付款後啟動。"
}

WHITELISTED_IDS: Set[str] = {"0922-049-032", "0922049032", "翁崇哲"}
APPROVED_BNI_TESTERS: Set[str] = set()
BNI_APPLICATIONS: List[Dict[str, Any]] = []
REQUEST_HISTORY: Dict[str, List[float]] = {}
YELLOW_WARNED: Set[str] = set()
RESPONSE_CACHE: Dict[str, Dict[str, Any]] = {}
SUSPENDED_CLIENTS: Dict[str, datetime] = {}
SECURITY_ALERTS: List[Dict[str, Any]] = []
PHOTO_REWARD_SUBMISSIONS: List[Dict[str, Any]] = []
DIAGNOSIS_LOGS: List[Dict[str, Any]] = []

def parse_semver(ver_str: str) -> tuple:
    clean = ver_str.strip().lstrip("vV").split("-")[0]
    parts = []
    for p in clean.split("."):
        try:
            parts.append(int(p))
        except ValueError:
            parts.append(0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])

@app.middleware("http")
async def mandatory_version_and_security_middleware(request: Request, call_next):
    # 1. Server-Enforced Mandatory Version Check (HTTP 426 Upgrade Required)
    if request.url.path.startswith("/api/v1/") and not request.url.path.startswith("/api/v1/admin"):
        client_version = (
            request.headers.get("X-App-Version")
            or request.query_params.get("client_version")
        )
        required_version = SYSTEM_CONFIG["latest_required_version"]

        if not client_version or parse_semver(client_version) < parse_semver(required_version):
            SECURITY_ALERTS.append({
                "timestamp": datetime.now().isoformat(),
                "client_id": request.client.host if request.client else "unknown",
                "reason": f"舊版或未標示版本之 App 嘗試連線 (收到: {client_version or '未提供'}, 要求最新: {required_version})",
                "action": "HTTP 426 Upgrade Required - 已直接拒絕服務"
            })
            return JSONResponse(
                status_code=426,
                content={
                    "error": "APP_UPDATE_REQUIRED",
                    "message": f"伺服器強制要求 App 必須更新至最新版本（v{required_version}）方可連線使用，目前拒絕服務。",
                    "client_version": client_version or "unknown",
                    "required_version": required_version,
                    "force_update": True
                }
            )

    # 2. Anti-False-Positive Two-Stage Rate Limiting & Whitelist Check
    if request.url.path.startswith("/api/v1/diagnose"):
        client_id = request.headers.get("X-User-Id") or (request.client.host if request.client else "unknown")
        user_role = request.headers.get("X-User-Role", "farmer")

        if client_id in WHITELISTED_IDS:
            return await call_next(request)

        now_dt = datetime.now()
        if client_id in SUSPENDED_CLIENTS:
            unlock_at = SUSPENDED_CLIENTS[client_id]
            if now_dt < unlock_at:
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": "RATE_LIMIT_SUSPENDED",
                        "message": "使用頻率異常，權限需暫停 3 小時（180 分鐘），若為正常使用誤判請聯繫祈農揚後台解鎖。",
                        "unlock_at": unlock_at.isoformat()
                    }
                )
            else:
                del SUSPENDED_CLIENTS[client_id]
                YELLOW_WARNED.discard(client_id)

        now_ts = time.time()
        timestamps = [t for t in REQUEST_HISTORY.get(client_id, []) if now_ts - t < 60]
        timestamps.append(now_ts)
        REQUEST_HISTORY[client_id] = timestamps

        max_quota = SYSTEM_CONFIG["role_quotas_per_min"].get(user_role, 10)
        warn_threshold = max(3, int(max_quota * 0.75))

        if warn_threshold <= len(timestamps) <= max_quota and client_id not in YELLOW_WARNED:
            YELLOW_WARNED.add(client_id)
            return JSONResponse(
                status_code=429,
                content={
                    "error": "RATE_LIMIT_YELLOW_WARNING",
                    "message": "操作頻率較高，請稍候 10 秒再送出下一筆診斷（防誤判緩衝提醒）。",
                    "retry_after_seconds": 10
                }
            )

        if len(timestamps) > max_quota:
            unlock_at = now_dt + timedelta(minutes=SYSTEM_CONFIG["suspension_minutes"])
            SUSPENDED_CLIENTS[client_id] = unlock_at
            SECURITY_ALERTS.append({
                "timestamp": now_dt.isoformat(),
                "client_id": client_id,
                "reason": f"60秒內請求達 {len(timestamps)} 次（超過身分上限 {max_quota} 次/分）",
                "action": "已強制暫停權限 3 小時並通報祈農揚有限公司後台（支援一鍵秒解鎖）",
                "unlock_at": unlock_at.isoformat()
            })
            return JSONResponse(
                status_code=429,
                content={
                    "error": "RATE_LIMIT_SUSPENDED",
                    "message": "使用頻率異常，權限需暫停 3 小時（180 分鐘），並已通報祈農揚有限公司。",
                    "unlock_at": unlock_at.isoformat()
                }
            )

    return await call_next(request)

class BniTestingApplication(BaseModel):
    bni_chapter_name: str
    bni_specialty: str
    user_name: str
    phone: str
    email: str

class DiagnosisRequest(BaseModel):
    lang: str = "zh-TW"
    region: str
    identity: str
    tester_chapter: Optional[str] = None
    bni_chapter_name: Optional[str] = None
    bni_specialty: Optional[str] = None
    user_name: str
    phone: str
    email: Optional[str] = None
    address: Optional[str] = None
    custom_identity: Optional[str] = None
    diag_category: str = "abiotic"
    symptom_text: str
    guided_answers: Optional[Dict[str, str]] = None
    env_json: Optional[Dict[str, Any]] = None
    photo_uploaded: bool = False
    photo_license_agreed: bool = False
    photo_filename: Optional[str] = None

class PhotoRewardApproval(BaseModel):
    submission_id: str
    approved_free_days: int
    admin_note: Optional[str] = None

class ServerVersionUpdate(BaseModel):
    latest_required_version: str

class AdminUnlockPayload(BaseModel):
    client_id: str
    add_to_whitelist: bool = True

@app.get("/api/v1/bootstrap")
def app_bootstrap(client_version: str = "2.9.4", lang: str = "zh-TW"):
    return {
        "force_update": False,
        "latest_version": SYSTEM_CONFIG["latest_required_version"],
        "paid_billing_period_active": SYSTEM_CONFIG["paid_billing_period_active"],
        "announcement": enforce_brand_guardrail(SYSTEM_CONFIG["announcement"]),
        "supported_languages": SYSTEM_CONFIG["supported_languages"],
        "supported_platforms": SYSTEM_CONFIG["supported_platforms"]
    }

@app.post("/api/v1/tester/apply-bni")
def apply_bni_free_testing(payload: BniTestingApplication):
    app_id = f"BNI-{len(BNI_APPLICATIONS)+1:04d}"
    auto_approved = (not SYSTEM_CONFIG["paid_billing_period_active"]) or (payload.phone in APPROVED_BNI_TESTERS)
    if auto_approved:
        APPROVED_BNI_TESTERS.add(payload.phone)
        WHITELISTED_IDS.add(payload.phone)

    record = {
        "application_id": app_id,
        "timestamp": datetime.now().isoformat(),
        "bni_chapter_name": payload.bni_chapter_name,
        "bni_specialty": payload.bni_specialty,
        "user_name": payload.user_name,
        "phone": payload.phone,
        "email": payload.email,
        "status": "APPROVED" if auto_approved else "PENDING_ADMIN_APPROVAL"
    }
    BNI_APPLICATIONS.append(record)
    return record

@app.post("/api/v1/admin/approve-bni/{application_id}")
def approve_bni_application(application_id: str):
    for item in BNI_APPLICATIONS:
        if item["application_id"] == application_id:
            item["status"] = "APPROVED"
            APPROVED_BNI_TESTERS.add(item["phone"])
            WHITELISTED_IDS.add(item["phone"])
            return {"status": "approved", "application": item}
    raise HTTPException(status_code=404, detail="找不到該筆 BNI 會員申請紀錄")

@app.post("/api/v1/diagnose")
def diagnose_crop(req: DiagnosisRequest):
    if req.photo_uploaded and not req.photo_license_agreed:
        raise HTTPException(status_code=400, detail="上傳照片前必須勾選同意授權祈農揚有限公司使用該照片；若不同意請勿上傳。")

    if req.identity == "tester":
        if req.tester_chapter == "BNI會員":
            if not req.bni_chapter_name or not req.bni_specialty or not req.user_name or not req.phone or not req.email:
                raise HTTPException(status_code=400, detail="BNI 會員必須完整填寫分會名稱、專業別、姓名、聯絡電話與電子郵件信箱。")
            if SYSTEM_CONFIG["paid_billing_period_active"] and req.phone not in APPROVED_BNI_TESTERS:
                raise HTTPException(status_code=403, detail="目前為正式收費期，您的 BNI 會員免費測試權限尚待祈農揚管理員後台核准開通。")
        else:
            if not req.tester_chapter or not req.user_name or not req.phone:
                raise HTTPException(status_code=400, detail="測試人員必須選擇類別（安信分會/其他人員），並填寫姓名與聯絡電話。")
    else:
        if not req.email or not req.phone:
            raise HTTPException(status_code=400, detail="非測試人員身分必須填寫人名、電子郵件信箱與聯絡電話（住址為選填）。")

    cache_key = hashlib.sha256(f"{req.region}|{req.identity}|{req.symptom_text}|{req.env_json}".encode()).hexdigest()
    cached = RESPONSE_CACHE.get(cache_key)
    if cached and (time.time() - cached["cached_at"] < 60):
        return cached["payload"]

    if req.photo_uploaded and req.photo_license_agreed:
        PHOTO_REWARD_SUBMISSIONS.append({
            "submission_id": f"PHOTO-{len(PHOTO_REWARD_SUBMISSIONS)+1:04d}",
            "timestamp": datetime.now().isoformat(),
            "user_name": req.user_name,
            "phone": req.phone,
            "email": req.email,
            "symptom": req.symptom_text,
            "photo_filename": req.photo_filename,
            "license_agreed": True,
            "approved_free_days": 0,
            "status": "PENDING_ADMIN_REVIEW"
        })

    is_anomaly = (req.identity == "other" and not req.custom_identity) or ("緊急" in req.symptom_text) or ("urgent" in req.symptom_text.lower())

    # 1. Complete Root Cause & Symptom Etiology
    is_stem_end_rot = any(k in req.symptom_text for k in ("蒂頭", "果蒂", "果梗", "包覆", "包在", "肚臍", "內部褐腐"))
    etiology_and_symptoms: List[str] = [
        "【完整病蟲害原因與發病環境解析】：高溫高濕、通風不良或氮肥過量導致細胞壁薄弱軟嫩，誘發病原菌孢子萌發或害蟲聚集繁殖，形成「環境逆境 ＋ 病蟲害入侵」複合危害。",
        "【典型病蟲害徵狀檢核】：① 真菌／細菌病害：葉片或果實出現水浸狀褐斑、同心輪紋凹陷、黴層或軟腐萎凋；② 刺吸式害蟲（蚜蟲／粉蝨／葉蟎）：葉背群集蟲體、新葉捲曲褪綠及煤煙病；③ 咀嚼式害蟲：葉片出現不規則孔洞或蟲糞殘留。"
    ]
    if is_stem_end_rot:
        etiology_and_symptoms.append("【花期著果病原包覆於蒂頭內（果蒂內部褐腐）成因與徵狀】：花期或幼果期高濕下病原侵染花托與果蒂基部，隨果實膨大包覆在蒂頭內部潛伏，成熟轉色期剖開可見蒂頭內側水浸狀褐腐與木栓化壞死向果肉延伸。")

    # 2. Priority Solutions Centered on Ki Nong Yang Products & Technical Consulting Pillars
    if req.region == "TW":
        priority_nutrition_solutions: List[str] = [
            "【祈農揚氣候韌性與碳源補給方案】：針對高溫或陰雨寡照引起之碳飢餓，優先導入祈農揚「農餘（Gremore）」補充可用碳骨架，並搭配「亮農（Brightish）」提升逆境生理調節與光合作業效率。",
            "【祈農揚營養抗病與品質強化方案】：降低速效氮肥，葉面補充祈農揚「葉厚大（Leafengine）」增厚角質層物理屏障，並搭配「緻農（Qflavor 醣類配方）」提升碳水化合物累積以降低染病率。",
            "【祈農揚根圈酸鹼優化與無毒生物製肥】：灌根導入祈農揚「富鉀天下（Sequel O.K. 鹼性配方）」調整土壤酸鹼度，結合無毒生物製肥技術與聯發生物科技（AGB）微生物肥料（溶磷菌 Fert P、菌根菌 Fert-VAM）。",
            "【祈農揚四大技術性顧問方案】：提供「① 減少化學藥劑的依賴、② 無毒生物製肥、③ 作物管理技術、④ 協助企業與農企進行農業碳管理」完整技術顧問支援。"
        ]
    else:
        priority_nutrition_solutions = [
            "【祈農揚國際產品解決方案一｜氣候韌性與碳源補給】：導入祈農揚「農餘（Gremore）」補給可用碳骨架，搭配「亮農（Brightish）」強化極端氣候下之逆境生理調節。",
            "【祈農揚國際產品解決方案二｜營養抗病與根圈優化】：葉面噴施祈農揚「葉厚大（Leafengine）」與「緻農（Qflavor 醣類配方）」強化細胞壁屏障以降低染病率；根圈則以祈農揚「富鉀天下（Sequel O.K. 鹼性配方）」調整酸鹼度。",
            "【祈農揚國際技術性顧問方案】：提供跨國農場、經銷夥伴與企業專案「① 減少化學藥劑的依賴、② 無毒生物製肥、③ 作物管理技術、④ 協助企業與農企進行農業碳管理」四大核心技術顧問服務。"
        ]

    sanitized_etiology = [enforce_brand_guardrail(s) for s in etiology_and_symptoms]
    sanitized_solutions = [enforce_brand_guardrail(s) for s in priority_nutrition_solutions]

    record = {
        "timestamp": datetime.now().isoformat(),
        "lang": req.lang,
        "region": req.region,
        "identity": req.identity,
        "tester_chapter": req.tester_chapter,
        "bni_chapter_name": req.bni_chapter_name,
        "bni_specialty": req.bni_specialty,
        "user_name": req.user_name,
        "phone": req.phone,
        "email": req.email,
        "symptom": enforce_brand_guardrail(req.symptom_text),
        "escalate_to_consultant": is_anomaly,
        "complete_etiology_and_symptoms": sanitized_etiology,
        "priority_nutrition_solutions": sanitized_solutions
    }
    DIAGNOSIS_LOGS.append(record)
    RESPONSE_CACHE[cache_key] = {"cached_at": time.time(), "payload": record}
    return record

@app.post("/api/v1/admin/unlock-client")
def admin_unlock_client(payload: AdminUnlockPayload):
    SUSPENDED_CLIENTS.pop(payload.client_id, None)
    REQUEST_HISTORY.pop(payload.client_id, None)
    YELLOW_WARNED.discard(payload.client_id)
    if payload.add_to_whitelist:
        WHITELISTED_IDS.add(payload.client_id)
    return {"status": "unlocked", "client_id": payload.client_id, "whitelisted": payload.add_to_whitelist}

@app.post("/api/v1/admin/set-required-version")
def set_required_version(payload: ServerVersionUpdate):
    SYSTEM_CONFIG["latest_required_version"] = payload.latest_required_version.strip().lstrip("vV")
    return {"status": "ok", "latest_required_version": SYSTEM_CONFIG["latest_required_version"]}

@app.post("/api/v1/admin/approve-photo-reward")
def approve_photo_reward(approval: PhotoRewardApproval):
    for item in PHOTO_REWARD_SUBMISSIONS:
        if item["submission_id"] == approval.submission_id:
            item["approved_free_days"] = approval.approved_free_days
            item["admin_note"] = approval.admin_note
            item["status"] = "APPROVED_BY_KINONGYANG"
            return {"status": "ok", "submission": item}
    raise HTTPException(status_code=404, detail="找不到該筆照片投稿紀錄")

@app.get("/api/v1/admin/changelog")
def get_admin_changelog(request: Request):
    # Strictly restricted to authenticated Admin/Developer; never exposed to Apple iOS or public App clients
    admin_token = request.headers.get("X-Admin-Auth")
    user_agent = request.headers.get("User-Agent", "")
    if admin_token != "kinongyang-dev-admin" or any(k in user_agent for k in ("iPhone", "iPad", "iPod", "CFNetwork")):
        raise HTTPException(status_code=403, detail="版本更新日誌僅限開發者或已驗證之管理員後台檢視，不對一般或 Apple iOS 使用者開放。")
    return {
        "visibility": "DEVELOPER_AND_ADMIN_ONLY",
        "latest_version": SYSTEM_CONFIG["latest_required_version"],
        "notes": [
            "v2.9.4.1-release (2026-12-15): 以 v2.5.0 完整前端 UI 為基準還原全數操作介面，無損整合 v2.6.0（繁中切換修復＋後台更新日誌權限隔離）與 v2.7.0（瓜果蒂頭包覆型褐腐病理與祈農揚產品處方）。",
            "v2.7.0-release (2026-12-14): 整合瓜果類花期著果「病原包覆於蒂頭內（果蒂內部褐腐）」實務病理辨識與對應之祈農揚（葉厚大 Leafengine、亮農 Brightish、農餘 Gremore）＋ 生物防治預防處方。",
            "v2.6.0-release (2026-12-14): 修復繁體中文語系切換點擊卡死問題，並將版本更新日誌鎖定為僅限開發者與管理員後台檢視。",
            "v2.5.0-release (2026-12-13): 全面確立祈農揚五大產品線（Gremore, Sequel O.K., Brightish, Leafengine, Qflavor）與四大技術性顧問方案為診斷核心。"
        ]
    }

# ==================== v2.9.4.1: Referral Profit-Sharing & Monthly 10 Free Consultations ====================
MONTHLY_FREE_CONSULTATIONS = 10
COMMISSION_RATE = 0.10
USER_MONTHLY_USAGE: Dict[str, Dict[str, Any]] = {}  # user_id -> { month: "YYYY-MM", used: int, is_paid: bool }
REFERRAL_RECORDS: List[Dict[str, Any]] = []
REFERRER_VALUE_SUMMARY: Dict[str, Dict[str, Any]] = {}

class MembershipTopupRequest(BaseModel):
    user_id: str
    user_name: str
    phone: str
    plan_code: str = "TW_60"
    amount_twd: int = 60
    referral_type: Optional[str] = None  # "code" or "name"
    referral_value: Optional[str] = None  # e.g. "KNY-888" or "代表人姓名"

def check_and_consume_monthly_free_quota(user_id: str) -> Dict[str, Any]:
    now_month = datetime.now().strftime("%Y-%m")
    record = USER_MONTHLY_USAGE.get(user_id)
    if not record or record["month"] != now_month:
        record = {"month": now_month, "used": 0, "is_paid": record["is_paid"] if record else False}
        USER_MONTHLY_USAGE[user_id] = record
    if (not SYSTEM_CONFIG["paid_billing_period_active"]) or record["is_paid"] or (user_id in WHITELISTED_IDS) or (user_id in APPROVED_BNI_TESTERS):
        return {"allowed": True, "exempt": True, "remaining": None}
    if record["used"] >= MONTHLY_FREE_CONSULTATIONS:
        return {"allowed": False, "exempt": False, "remaining": 0}
    record["used"] += 1
    return {"allowed": True, "exempt": False, "remaining": MONTHLY_FREE_CONSULTATIONS - record["used"]}

@app.post("/api/v1/membership/topup")
def membership_topup_with_referral(payload: MembershipTopupRequest):
    now_month = datetime.now().strftime("%Y-%m")
    USER_MONTHLY_USAGE[payload.user_id] = {"month": now_month, "used": 0, "is_paid": True}
    ref_val = (payload.referral_value or "").strip()
    ref_type = (payload.referral_type or "code") if ref_val else None

    entry = {
        "timestamp": datetime.now().isoformat(),
        "user_id": payload.user_id,
        "user_name": payload.user_name,
        "phone": payload.phone,
        "plan_code": payload.plan_code,
        "amount_twd": payload.amount_twd,
        "referral_type": ref_type,
        "referral_value": ref_val or None
    }
    REFERRAL_RECORDS.append(entry)

    if ref_val:
        stats = REFERRER_VALUE_SUMMARY.setdefault(ref_val, {
            "referral_type": ref_type,
            "referral_value": ref_val,
            "referred_members": 0,
            "total_amount_twd": 0,
            "estimated_commission_twd": 0
        })
        stats["referred_members"] += 1
        stats["total_amount_twd"] += payload.amount_twd
        stats["estimated_commission_twd"] = round(stats["total_amount_twd"] * COMMISSION_RATE)

    return {"status": "ok", "topup": entry, "commission_rate": COMMISSION_RATE}

@app.get("/api/v1/admin/referral-stats")
def get_admin_referral_stats(request: Request):
    admin_token = request.headers.get("X-Admin-Auth")
    if admin_token != "kinongyang-dev-admin":
        raise HTTPException(status_code=403, detail="僅限管理員檢視推薦價值統計與分潤報表。")
    return {
        "commission_rate": COMMISSION_RATE,
        "total_records": len(REFERRAL_RECORDS),
        "referrers": list(REFERRER_VALUE_SUMMARY.values()),
        "records": REFERRAL_RECORDS
    }

# ==================== v2.9.4: Strict Contact Validation for Customized & Backend Services ====================
CUSTOM_SERVICE_REQUESTS: List[Dict[str, Any]] = []

class CustomServiceRequest(BaseModel):
    user_name: Optional[str] = None
    phone: Optional[str] = None
    email: Optional[str] = None
    region: Optional[str] = None
    service_description: Optional[str] = None
    is_paid_member: bool = False

@app.post("/api/v1/services/custom-request")
def submit_custom_service_request(payload: CustomServiceRequest):
    missing = []
    if not (payload.user_name or "").strip():
        missing.append("聯絡人姓名")
    if not (payload.phone or "").strip():
        missing.append("聯絡電話")
    if not (payload.email or "").strip() or "@" not in (payload.email or ""):
        missing.append("有效的電子郵件信箱 (Email)")
    if not (payload.region or "").strip():
        missing.append("所在地區")
    if not (payload.service_description or "").strip():
        missing.append("服務需求簡述")

    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"需客製化服務與其他後台服務的客戶，必須完整填入聯絡方式等資訊。缺少欄位：{'、'.join(missing)}"
        )

    if SYSTEM_CONFIG["paid_billing_period_active"] and not payload.is_paid_member:
        raise HTTPException(
            status_code=403,
            detail="正式收費期開始後，需客製化處理的疑難雜症僅開放給付費會員。"
        )

    record = {
        "request_id": f"CSR-{len(CUSTOM_SERVICE_REQUESTS)+1:04d}",
        "timestamp": datetime.now().isoformat(),
        "user_name": payload.user_name.strip(),
        "phone": payload.phone.strip(),
        "email": payload.email.strip(),
        "region": payload.region.strip(),
        "service_description": payload.service_description.strip(),
        "status": "PENDING_QUOTE_APPROVAL_AND_PAYMENT",
        "policy": SYSTEM_CONFIG.get("custom_service_policy")
    }
    CUSTOM_SERVICE_REQUESTS.append(record)
    return {"status": "ok", "request": record}

# ==================== v2.9.4: Crop Category & Soil/Water Lab Report Analysis ====================
LAB_REPORT_RECORDS: List[Dict[str, Any]] = []

class LabReportUploadRequest(BaseModel):
    user_name: Optional[str] = None
    phone: Optional[str] = None
    region: str = "TW"
    crop_category: str = "未指定"
    report_type: str = "土壤檢測報告"
    filename: str
    ph: Optional[float] = None
    ec: Optional[float] = None
    organic_matter_pct: Optional[float] = None

def analyze_crop_and_lab_report(crop_category: str, ph: Optional[float], ec: Optional[float], om: Optional[float]) -> List[str]:
    insights: List[str] = []
    if ph is not None:
        if "喜酸" in crop_category:
            if ph > 5.5:
                insights.append(f"【{crop_category} pH 判讀】：目前 pH {ph} 偏高（喜酸作物通常適宜 pH 4.5～5.5），建議評估根圈酸化調節與避免鹼性資材。")
            else:
                insights.append(f"【{crop_category} pH 判讀】：目前 pH {ph} 落於喜酸作物適宜範圍。")
        else:
            if ph < 5.5:
                insights.append(f"【{crop_category} pH 判讀】：目前 pH {ph} 偏酸，可能影響磷、鈣、鎂吸收；優先建議導入祈農揚「富鉀天下（Sequel O.K. 鹼性配方）」調整土壤酸鹼度並優化根圈環境。")
            elif ph > 7.5:
                insights.append(f"【{crop_category} pH 判讀】：目前 pH {ph} 偏鹼，可能影響鐵、鋅、錳等微量元素有效性，建議留意螯合微量元素與有機質緩衝。")
            else:
                insights.append(f"【{crop_category} pH 判讀】：目前 pH {ph} 屬中性至微酸之一般適宜範圍。")
    if ec is not None:
        if ec >= 2.0:
            insights.append(f"【{crop_category} EC 電導度判讀】：目前 EC {ec} dS/m 偏高，有鹽分累積風險；建議暫緩速效化肥、加強灌溉洗鹽，並搭配祈農揚「農餘（Gremore）」碳源補給協助維持根系活力。")
        else:
            insights.append(f"【{crop_category} EC 電導度判讀】：目前 EC {ec} dS/m 尚屬安全範圍。")
    if om is not None:
        if om < 2.0:
            insights.append(f"【{crop_category} 有機質判讀】：目前有機質 {om}% 偏低，建議結合無毒生物製肥與微生物菌群管理提升土壤緩衝與保肥力。")
        else:
            insights.append(f"【{crop_category} 有機質判讀】：目前有機質 {om}% 基礎良好，可持續配合定期碳源與菌群維護。")
    return [enforce_brand_guardrail(x) for x in insights]

@app.post("/api/v1/reports/upload")
def upload_lab_report(payload: LabReportUploadRequest):
    analysis = analyze_crop_and_lab_report(payload.crop_category, payload.ph, payload.ec, payload.organic_matter_pct)
    record = {
        "report_id": f"LAB-{len(LAB_REPORT_RECORDS)+1:04d}",
        "timestamp": datetime.now().isoformat(),
        "user_name": payload.user_name,
        "phone": payload.phone,
        "region": payload.region,
        "crop_category": payload.crop_category,
        "report_type": payload.report_type,
        "filename": payload.filename,
        "ph": payload.ph,
        "ec": payload.ec,
        "organic_matter_pct": payload.organic_matter_pct,
        "cross_analysis": analysis,
        "status": "RECEIVED"
    }
    LAB_REPORT_RECORDS.append(record)
    return {"status": "ok", "report": record}
