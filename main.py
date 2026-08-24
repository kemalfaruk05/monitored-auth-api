from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Annotated
from time import perf_counter

import jwt
import psutil
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jwt.exceptions import InvalidTokenError
from pwdlib import PasswordHash
from sqlalchemy.exc import IntegrityError
from sqlmodel import Field, Session, SQLModel, create_engine, select
from prometheus_client import Counter, Histogram, make_asgi_app, Gauge
import time
import threading
# --------------------------------------------------
# AKTİF TOKEN TAKİBİ (in-memory)
# --------------------------------------------------

ACTIVE_TOKENS: set[str] = set()
# --------------------------------------------------
# GÜVENLİK AYARLARI
# --------------------------------------------------

# Daha önce terminalde oluşturduğun secret key'i buraya yaz.
SECRET_KEY = "336d1c267a78bfa9ef69e8b9d538840926168071eddd49ac98fd353c58d7ce32"

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

password_hasher = PasswordHash.recommended()

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


# --------------------------------------------------
# DATABASE AYARLARI
# --------------------------------------------------

# Proje klasörünün içinde users.db adında bir dosya oluşturulur.
DATABASE_FILE_NAME = "users.db"
DATABASE_URL = f"sqlite:///{DATABASE_FILE_NAME}"

# SQLite'ın FastAPI'nin farklı thread'lerinden kullanılabilmesi için:
connect_args = {
    "check_same_thread": False
}

engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
    echo=False,
)


# --------------------------------------------------
# DATABASE TABLOSU
# --------------------------------------------------

class User(SQLModel, table=True):
    """
    Database içindeki users tablosunu temsil eder.
    """

    __tablename__ = "users"

    id: int | None = Field(
        default=None,
        primary_key=True,
    )

    username: str = Field(
        index=True,
        sa_column_kwargs={"unique": True},
    )

    # Gerçek şifreyi değil, hash'lenmiş şifreyi saklıyoruz.
    hashed_password: str


# --------------------------------------------------
# API MODELLERİ
# --------------------------------------------------

class RegisterRequest(SQLModel):
    """
    Register endpoint'ine gönderilecek veri.
    """

    username: str = Field(
        min_length=3,
        max_length=30,
    )

    password: str = Field(
        min_length=6,
        max_length=100,
    )


class UserResponse(SQLModel):
    """
    Kullanıcıya döndürülecek güvenli cevap.
    hashed_password özellikle burada bulunmuyor.
    """

    id: int
    username: str


class TokenResponse(SQLModel):
    access_token: str
    token_type: str


# --------------------------------------------------
# DATABASE FONKSİYONLARI
# --------------------------------------------------

def create_db_and_tables() -> None:
    """
    users.db dosyasını ve users tablosunu oluşturur.
    Tablo zaten varsa yeniden oluşturmaz.
    """

    SQLModel.metadata.create_all(engine)


def get_session():
    """
    Her API isteği için bir database session açar.
    İstek tamamlanınca session otomatik kapanır.
    """

    with Session(engine) as session:
        yield session


SessionDep = Annotated[Session, Depends(get_session)]


def get_user_by_username(
    session: Session,
    username: str,
) -> User | None:
    """
    Database'de username'e göre kullanıcı arar.
    """

    statement = select(User).where(
        User.username == username
    )

    return session.exec(statement).first()


# --------------------------------------------------
# TOKEN FONKSİYONLARI
# --------------------------------------------------

def create_access_token(username: str) -> str:
    """
    Kullanıcı adına bağlı, süreli JWT token üretir.
    """

    expiration_time = datetime.now(timezone.utc) + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    token_payload = {
        "sub": username,
        "exp": expiration_time,
    }

    return jwt.encode(
        token_payload,
        SECRET_KEY,
        algorithm=ALGORITHM,
    )


TokenDep = Annotated[str, Depends(oauth2_scheme)]


def get_current_user(
    token: TokenDep,
    session: SessionDep,
) -> User:
    """
    Bearer token'ı doğrular.
    Token içindeki username ile database'den kullanıcıyı bulur.
    """

    authentication_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Token geçersiz veya süresi dolmuş.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
        )

        username = payload.get("sub")

        if not username:
            raise authentication_error

    except InvalidTokenError:
        raise authentication_error

    user = get_user_by_username(
        session=session,
        username=username,
    )

    if not user:
        raise authentication_error

    return user


CurrentUserDep = Annotated[
    User,
    Depends(get_current_user),
]


# --------------------------------------------------
# UYGULAMA BAŞLATMA
# --------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    create_db_and_tables()

    metrics_thread = threading.Thread(
        target=collect_system_metrics,
        daemon=True,
    )
    metrics_thread.start()

    yield

HTTP_REQUESTS_TOTAL = Counter(
    "fastapi_http_requests_total",
    "FastAPI uygulamasına gelen toplam HTTP isteği",
    ["method", "endpoint", "status"],
)

HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "fastapi_http_request_duration_seconds",
    "FastAPI HTTP isteklerinin tamamlanma süresi",
    ["method", "endpoint"],
)

LOGIN_ATTEMPTS_TOTAL = Counter(
    "fastapi_login_attempts_total",
    "Toplam login denemesi",
    ["result"],
)

ACTIVE_SESSIONS = Gauge(
    "fastapi_active_sessions_total",
    "Şu anda aktif olan oturum sayısı",
)

CPU_USAGE_PERCENT = Gauge(
    "fastapi_process_cpu_percent",
    "API process'inin CPU kullanım yüzdesi",
)

MEMORY_USAGE_BYTES = Gauge(
    "fastapi_process_memory_bytes",
    "API process'inin bellek kullanımı (byte)",
)

app = FastAPI(
    title="Database Login API",
    description="SQLite, JWT ve Postman ile kullanıcı sistemi",
    version="2.0.0",
    lifespan=lifespan,
)

def collect_system_metrics():
    process = psutil.Process()
    # İlk çağrı her zaman 0.0 döner, bu yüzden bir kere "ısındırıyoruz"
    process.cpu_percent(interval=None)

    while True:
        CPU_USAGE_PERCENT.set(process.cpu_percent(interval=None))
        MEMORY_USAGE_BYTES.set(process.memory_info().rss)
        time.sleep(2)  # her 2 saniyede bir güncelle

metrics_app = make_asgi_app()

app.mount("/metrics", metrics_app)
@app.middleware("http")
async def prometheus_middleware(
    request: Request,
    call_next,
):
    # Prometheus'un kendi metrics isteğini ölçmeyelim.
    if request.url.path.startswith("/metrics"):
        return await call_next(request)

    start_time = perf_counter()
    status_code = 500

    try:
        response = await call_next(request)
        status_code = response.status_code
        return response

    finally:
        duration = perf_counter() - start_time

        route = request.scope.get("route")

        if route and hasattr(route, "path"):
            endpoint = route.path
        else:
            endpoint = request.url.path

        HTTP_REQUESTS_TOTAL.labels(
            method=request.method,
            endpoint=endpoint,
            status=str(status_code),
        ).inc()

        HTTP_REQUEST_DURATION_SECONDS.labels(
            method=request.method,
            endpoint=endpoint,
        ).observe(duration)

# --------------------------------------------------
# ENDPOINT'LER
# --------------------------------------------------

@app.get("/")
def home():
    return {
        "message": "Database Login API çalışıyor.",
        "database": DATABASE_FILE_NAME,
        "register": "POST /register",
        "login": "POST /login",
        "profile": "GET /me",
        "documentation": "/docs",
    }


@app.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(
    request: RegisterRequest,
    session: SessionDep,
):
    """
    Kullanıcıyı database'e kaydeder.
    """

    normalized_username = request.username.strip().lower()

    existing_user = get_user_by_username(
        session=session,
        username=normalized_username,
    )

    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Bu kullanıcı adı zaten kullanılıyor.",
        )

    hashed_password = password_hasher.hash(
        request.password
    )

    database_user = User(
        username=normalized_username,
        hashed_password=hashed_password,
    )

    session.add(database_user)

    try:
        session.commit()
        session.refresh(database_user)

    except IntegrityError:
        session.rollback()

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Bu kullanıcı adı zaten kullanılıyor.",
        )

    return database_user

@app.post(
    "/login",
    response_model=TokenResponse,
)
def login(
    session: SessionDep,
    form_data: Annotated[
        OAuth2PasswordRequestForm,
        Depends(),
    ],
):
    normalized_username = form_data.username.strip().lower()

    user = get_user_by_username(
        session=session,
        username=normalized_username,
    )

    # 1. Kullanıcı database'de yoksa başarısız login sayacı artar.
    if not user:
        LOGIN_ATTEMPTS_TOTAL.labels(
            result="failure"
        ).inc()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Kullanıcı adı veya şifre yanlış.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    password_is_correct = password_hasher.verify(
        form_data.password,
        user.hashed_password,
    )

    # 2. Şifre yanlışsa başarısız login sayacı artar.
    if not password_is_correct:
        LOGIN_ATTEMPTS_TOTAL.labels(
            result="failure"
        ).inc()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Kullanıcı adı veya şifre yanlış.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # 3. Kullanıcı ve şifre doğruysa başarılı login sayacı artar.
    LOGIN_ATTEMPTS_TOTAL.labels(
        result="success"
    ).inc()

    access_token = create_access_token(
        username=user.username
    )

    ACTIVE_TOKENS.add(access_token)
    ACTIVE_SESSIONS.inc()

    return {
        "access_token": access_token,
        "token_type": "bearer",
    }

@app.post("/logout")
def logout(
    current_user: CurrentUserDep,
    token: TokenDep,
):
    if token not in ACTIVE_TOKENS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Zaten çıkış yapılmış.",
        )

    ACTIVE_TOKENS.remove(token)
    ACTIVE_SESSIONS.dec()

    return {"message": "Çıkış yapıldı."}

@app.get(
    "/me",
    response_model=UserResponse,
)
def get_my_profile(
    current_user: CurrentUserDep,
):
    """
    Geçerli Bearer token'a sahip kullanıcının
    database kayıtlarını döndürür.
    """

    return current_user