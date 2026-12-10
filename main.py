import re
import time
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(title="祈農揚 AI 農業技術支援系統 API", version="1.9.0-release")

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
    "current_min_version": "1.9.0",
    "latest_version": "1.9.0",
    "force_update": False,
    "announcement": "歡迎使用祈農揚 v1.9！支援 Android / iOS 雙平台，新增代表性作物照片貢獻獎勵與異常高頻流量保護機制。",
    "supported_languages": ["zh-TW", "en"],
    "supported_platforms": ["android", "ios", "web"],
    "rate_limit_max_per_min": 8,
    "suspension_minutes": 180,  # 3 hours
    "payment_enabled": False,
    "pricing": {"TW": "NT$60/月", "OVERSEAS": "US$2/月"},
    "consultant_contact": {"name": "翁崇哲 (Newman)", "phone": "0922-049-032"}
}

REQUEST_HISTORY: Dict[str, List[float]] = {}
SUSPENDED_CLIENTS: Dict[str, datetime] = {}
SECURITY_ALERTS: List[Dict[str, Any]] = []
PHOTO_REWARD_SUBMISSIONS: List[Dict[str, Any]] = []
DIAGNOSIS_LOGS: List[Dict[str, Any]] = []

@app.middleware("http")
async def rate_limit_and_suspension_middleware(request: Request, call_next):
    if request.url.path.startswith("/api/v1/diagnose"):
        client_id = request.headers.get("X-User-Id") or (request.client.host if request.client else "unknown")
        now_dt = datetime.now()

        if client_id in SUSPENDED_CLIENTS:
            unlock_at = SUSPENDED_CLIENTS[client_id]
            if now_dt < unlock_at:
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": "RATE_LIMIT_SUSPENDED",
                        "message": "使用頻率異常，權限需暫停 3 小時（180 分鐘），請於冷卻期結束後再試。",
                        "unlock_at": unlock_at.isoformat()
                    }
                )
            else:
                del SUSPENDED_CLIENTS[client_id]

        now_ts = time.time()
        timestamps = [t for t in REQUEST_HISTORY.get(client_id, []) if now_ts - t < 60]
        timestamps.append(now_ts)
        REQUEST_HISTORY[client_id] = timestamps

        if len(timestamps) > SYSTEM_CONFIG["rate_limit_max_per_min"]:
            unlock_at = now_dt + timedelta(minutes=SYSTEM_CONFIG["suspension_minutes"])
            SUSPENDED_CLIENTS[client_id] = unlock_at
            alert_record = {
                "timestamp": now_dt.isoformat(),
                "client_id": client_id,
                "reason": f"60秒內請求達 {len(timestamps)} 次（疑似程式爬蟲或蒸餾行為）",
                "action": "已強制暫停權限 3 小時並通報祈農揚有限公司後台",
                "unlock_at": unlock_at.isoformat()
            }
            SECURITY_ALERTS.append(alert_record)
            return JSONResponse(
                status_code=429,
                content={
                    "error": "RATE_LIMIT_SUSPENDED",
                    "message": "使用頻率異常，權限需暫停 3 小時（180 分鐘），並已通報祈農揚有限公司。",
                    "unlock_at": unlock_at.isoformat()
                }
            )

    return await call_next(request)

class DiagnosisRequest(BaseModel):
    lang: str = "zh-TW"
    region: str
    identity: str
    tester_chapter: Optional[str] = None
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

@app.get("/api/v1/bootstrap")
def app_bootstrap(client_version: str = "1.9.0", lang: str = "zh-TW"):
    need_update = SYSTEM_CONFIG["force_update"] and (client_version != SYSTEM_CONFIG["latest_version"])
    return {
        "force_update": need_update,
        "latest_version": SYSTEM_CONFIG["latest_version"],
        "announcement": enforce_brand_guardrail(SYSTEM_CONFIG["announcement"]),
        "supported_languages": SYSTEM_CONFIG["supported_languages"],
        "supported_platforms": SYSTEM_CONFIG["supported_platforms"],
        "payment_enabled": SYSTEM_CONFIG["payment_enabled"]
    }

@app.post("/api/v1/diagnose")
def diagnose_crop(req: DiagnosisRequest):
    if req.photo_uploaded and not req.photo_license_agreed:
        raise HTTPException(status_code=400, detail="上傳照片前必須勾選同意授權祈農揚有限公司使用該照片；若不同意請勿上傳。")

    if req.identity == "tester":
        if not req.tester_chapter or not req.user_name or not req.phone:
            raise HTTPException(status_code=400, detail="測試人員必須選擇類別（安信分會/其他人員），並填寫姓名與聯絡電話。")
    else:
        if not req.email or not req.phone:
            raise HTTPException(status_code=400, detail="非測試人員身分必須填寫人名、電子郵件信箱與聯絡電話（住址為選填）。")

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

    if req.region == "TW" and req.identity in ("farmer", "tester"):
        bullet_solutions: List[str] = [
            "【根圈環境與微生物協同｜灌根處理】：建議補充腐植酸／黃腐酸（Humic & Fulvic Acids）或祈農揚「富鉀天下（Sequel O.K. 鹼性配方）」調整酸鹼度，並搭配聯發生物科技（AGB）微生物肥料「溶磷菌（Fert P）」及「菌根菌（Fert-VAM）」強化開根與解磷效率。",
            "【抗逆境與細胞修復｜葉面噴灑】：導入海藻精（Seaweed Extract）、游離胺基酸（Free Amino Acids）及甜菜鹼（Glycine Betaine）等抗逆境機能成分，並搭配祈農揚「農餘（Gremore）」與「亮農（Brightish）」緩解熱障礙並提升耐受度。",
            "【葉片厚實與醣類累積｜葉面噴灑】：補充矽酸鉀（Potassium Silicate）、螯合鈣鎂硼（Chelated Ca/Mg/B）或祈農揚「葉厚大（Leafengine）」及「緻農（Qflavor 醣類配方）」，加速生長勢恢復。"
        ]
    else:
        bullet_solutions = [
            "【抗逆境生物刺激成分｜葉面調理】：建議於清晨或傍晚葉面補充海藻精（Seaweed Extract）、游離胺基酸（Free Amino Acids）及矽酸鉀（Potassium Silicate），提升細胞保水力與高溫／乾旱耐受度，並調整灌溉至清晨進行。",
            "【根圈微生態與土壤有機碳｜灌根養護】：導入腐植酸／黃腐酸（Humic & Fulvic Acids）、甲殼素（Chitosan）與有益微生物菌群（溶磷菌、枯草桿菌、菌根菌），減少化學藥劑依賴，強化土壤有機質與保水緩衝力。",
            "【農業碳管理與永續專案支援】：祈農揚提供完整農業 ESG、土壤碳匯與抗氣候逆境技術顧問支援（純技術與成分指導，不推銷商業商品）。"
        ]

    sanitized_solutions = [enforce_brand_guardrail(s) for s in bullet_solutions]

    record = {
        "timestamp": datetime.now().isoformat(),
        "lang": req.lang,
        "region": req.region,
        "identity": req.identity,
        "user_name": req.user_name,
        "phone": req.phone,
        "symptom": enforce_brand_guardrail(req.symptom_text),
        "escalate_to_consultant": is_anomaly,
        "bulleted_solutions": sanitized_solutions
    }
    DIAGNOSIS_LOGS.append(record)
    return record

@app.post("/api/v1/admin/approve-photo-reward")
def approve_photo_reward(approval: PhotoRewardApproval):
    # 僅限祈農揚有限公司管理員後台決定並核發免費使用天數
    for item in PHOTO_REWARD_SUBMISSIONS:
        if item["submission_id"] == approval.submission_id:
            item["approved_free_days"] = approval.approved_free_days
            item["admin_note"] = approval.admin_note
            item["status"] = "APPROVED_BY_KINONGYANG"
            return {"status": "ok", "submission": item}
    raise HTTPException(status_code=404, detail="找不到該筆照片投稿紀錄")
