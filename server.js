/**
 * ============================================================================
 * T.C. SELÇUK ÜNİVERSİTESİ TEKNOLOJİ FAKÜLTESİ
 * MERKEZİ TEK ŞİFRE GİRİŞ SİSTEMİ (SSO) & STAJ OTOMASYONU
 *
 * Gerçek Üniversite Test API Entegrasyonu:
 *   POST https://tf.selcuk.edu.tr/testapi/hesap/dogrula
 *   GET  https://tf.selcuk.edu.tr/testapi/ogrenci/{ogrenci_no}
 * ============================================================================
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 4000);
const UNIV_API_BASE = (process.env.UNIV_API_URL || 'https://tf.selcuk.edu.tr/testapi').replace(/\/$/, '');
const DB_FILE = path.join(__dirname, 'sso_db.json');

// 3. hatalı girişten itibaren artımlı bekleme süreleri (dakika):
// 3. hata -> 15 dk | 4. -> 30 dk | 5. -> 60 dk | 6. -> 6 saat (360) | 7. -> 1 gün (1440) | 8+ -> Kalıcı Kilit (1 hafta)
const ESCALATION_MINUTES = [15, 30, 60, 360, 1440, 10080];

// =========================================================================
// 1. RS256 ASİMETRİK ANAHTAR ÇİFTİ (JWT İMZA & JWKS DOĞRULAMA)
// =========================================================================
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});
const publicJwk = crypto.createPublicKey(publicKey).export({ format: 'jwk' });
const JWKS_PAYLOAD = {
    keys: [{ ...publicJwk, kid: 'selcuk-tf-sso-2026-v3', alg: 'RS256', use: 'sig' }]
};

function base64UrlEncode(input) {
    return Buffer.from(input).toString('base64url');
}

function signRs256Jwt(payload) {
    const header = { alg: 'RS256', typ: 'JWT', kid: 'selcuk-tf-sso-2026-v3' };
    const encodedHeader = base64UrlEncode(JSON.stringify(header));
    const encodedPayload = base64UrlEncode(JSON.stringify(payload));
    const unsigned = `${encodedHeader}.${encodedPayload}`;
    const signature = crypto.sign('RSA-SHA256', Buffer.from(unsigned), privateKey).toString('base64url');
    return `${unsigned}.${signature}`;
}

function verifyRs256Jwt(token) {
    try {
        const parts = String(token || '').split('.');
        if (parts.length !== 3) return null;
        const [h, p, s] = parts;
        const isValid = crypto.verify('RSA-SHA256', Buffer.from(`${h}.${p}`), publicKey, Buffer.from(s, 'base64url'));
        if (!isValid) return null;
        const payload = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
        if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) return null;
        return payload;
    } catch {
        return null;
    }
}

// =========================================================================
// 2. KALICI VERİTABANI (sso_db.json) & BAŞLANGIÇ VERİLERİ
// =========================================================================
function createSeedDatabase() {
    return {
        users: [
            {
                kullaniciId: 'SU-AKD-7121',
                username: 'ekaraca',
                adSoyad: 'Doç. Dr. Ecrin Karaca',
                kurumsalEposta: 'ekaraca@selcuk.edu.tr',
                birim: 'Teknoloji Fakültesi • Bilgisayar Mühendisliği Bölümü',
                birimKodu: 'BM',
                temelTip: 'AKADEMISYEN',
                isSsoAdmin: false,
                unvan: 'Danışman Öğretim Üyesi (Sicil: 7121)',
                is2FAEnabled: false,
                profiller: [
                    {
                        profilId: 'P-BB-7121',
                        bolumKodu: 'BM',
                        bolumAdi: 'Bilgisayar Mühendisliği',
                        rolAdi: 'Akademisyen / Danışman',
                        ogrenciNo: '7121',
                        tur: 'AKADEMISYEN',
                        sinif: 'Öğretim Üyesi',
                        appRoles: [
                            { appCode: 'staj-otomasyonu', role: 'Staj Komisyon Başkanı' },
                            { appCode: 'lisans-projeleri', role: 'Proje Danışmanı' },
                            { appCode: 'bolum-kurul', role: 'Bölüm Kurul Üyesi' },
                            { appCode: 'mudek-otomasyonu', role: 'MÜDEK Değerlendiricisi' }
                        ]
                    },
                    {
                        profilId: 'P-BBK-7121',
                        bolumKodu: 'BM',
                        bolumAdi: 'Bilgisayar Mühendisliği',
                        rolAdi: 'Bölüm Başkanı',
                        ogrenciNo: '7121',
                        tur: 'BOLUM_BASKANI',
                        sinif: 'Yönetim Rolü',
                        appRoles: [
                            { appCode: 'staj-otomasyonu', role: 'Staj Komisyon Başkanı' },
                            { appCode: 'ders-programi', role: 'Program Onay Yetkilisi' },
                            { appCode: 'etik-kurul', role: 'Etik Kurul Üyesi' }
                        ]
                    }
                ]
            },
            {
                kullaniciId: 'SU-OGR-202633001',
                username: '202633001',
                adSoyad: 'Erkan Yavuz',
                kurumsalEposta: '202633001@ogr.selcuk.edu.tr',
                birim: 'Teknoloji Fakültesi • Bilgisayar Mühendisliği Bölümü',
                birimKodu: 'BM',
                temelTip: 'OGRENCI',
                isSsoAdmin: false,
                unvan: 'Lisans Öğrencisi (1. Sınıf)',
                is2FAEnabled: false,
                profiller: [
                    {
                        profilId: 'P-BM-202633001',
                        bolumKodu: 'BM',
                        bolumAdi: 'Bilgisayar Mühendisliği',
                        rolAdi: 'Öğrenci (Anadal)',
                        ogrenciNo: '202633001',
                        tur: 'ANADAL',
                        sinif: '1. Sınıf',
                        appRoles: [
                            { appCode: 'staj-otomasyonu', role: 'BM Stajyer Öğrenci' },
                            { appCode: 'ders-programi', role: 'Öğrenci' }
                        ]
                    }
                ]
            },
            {
                kullaniciId: 'SU-OGR-240234020',
                username: '240234020',
                adSoyad: 'Nur Yıldız',
                kurumsalEposta: '240234020@ogr.selcuk.edu.tr',
                birim: 'Teknoloji Fakültesi • Bilgisayar Mühendisliği Bölümü',
                birimKodu: 'BM',
                temelTip: 'OGRENCI',
                isSsoAdmin: false,
                unvan: 'Lisans Öğrencisi (4. Sınıf)',
                is2FAEnabled: false,
                profiller: [
                    {
                        profilId: 'P-BM-240234020',
                        bolumKodu: 'BM',
                        bolumAdi: 'Bilgisayar Mühendisliği',
                        rolAdi: 'Öğrenci (Anadal)',
                        ogrenciNo: '240234020',
                        tur: 'ANADAL',
                        sinif: '4. Sınıf',
                        appRoles: [
                            { appCode: 'staj-otomasyonu', role: 'BM Stajyer Öğrenci' },
                            { appCode: 'mezuniyet-otomasyonu', role: 'Mezuniyet Adayı' },
                            { appCode: 'lisans-projeleri', role: 'Bitirme Projesi Öğrencisi' }
                        ]
                    }
                ]
            },
            {
                kullaniciId: 'SU-PRS-7170',
                username: 'rcoskun',
                adSoyad: 'Şef Rabia Coşkun',
                kurumsalEposta: 'rcoskun@selcuk.edu.tr',
                birim: 'Teknoloji Fakültesi • Teknoloji Fakültesi Dekanlığı',
                birimKodu: 'TF-DEK',
                temelTip: 'PERSONEL',
                isSsoAdmin: false,
                unvan: 'İdari Personel (Sicil: 7170)',
                is2FAEnabled: false,
                profiller: [
                    {
                        profilId: 'P-PRS-7170',
                        bolumKodu: 'TF-DEK',
                        bolumAdi: 'Teknoloji Fakültesi Dekanlığı',
                        rolAdi: 'İdari Personel',
                        ogrenciNo: '7170',
                        tur: 'PERSONEL',
                        sinif: 'Personel',
                        appRoles: [
                            { appCode: 'iskur-genclik', role: 'Birim Puantaj Sorumlusu' },
                            { appCode: 'laboratuvar-envanter', role: 'Envanter Memuru' },
                            { appCode: 'mezuniyet-otomasyonu', role: 'İlişik Kesme Personeli' }
                        ]
                    }
                ]
            },
            {
                kullaniciId: 'SU-ADM-9001',
                username: 'sso.admin',
                localPassword: '123',
                adSoyad: 'SSO Sistem Yöneticisi',
                kurumsalEposta: 'sso.admin@selcuk.edu.tr',
                birim: 'Teknoloji Fakültesi • Bilgi İşlem & SSO Koordinatörlüğü',
                birimKodu: 'TF-BIM',
                temelTip: 'ADMIN',
                isSsoAdmin: true,
                unvan: 'SSO Sistem Yöneticisi',
                is2FAEnabled: true,
                profiller: [
                    {
                        profilId: 'P-ADM-9001',
                        bolumKodu: 'TF-BIM',
                        bolumAdi: 'Bilgi İşlem & SSO Koordinatörlüğü',
                        rolAdi: 'SSO Admin',
                        ogrenciNo: '9001',
                        tur: 'ADMIN',
                        sinif: 'Sistem Yöneticisi',
                        appRoles: [
                            { appCode: 'staj-otomasyonu', role: 'Sistem Yöneticisi' }
                        ]
                    }
                ]
            }
        ],
        // E-posta bazlı kilit & başarısız deneme takibi (tüm üniversite hesapları için çalışır)
        loginAttempts: {},
        applications: [
            { id: 'app-1', code: 'staj-otomasyonu', name: 'Staj Otomasyonu', desc: 'Zorunlu staj başvurusu, çevrimiçi staj defteri girişi ve komisyon onay portalı.', tech: 'Node.js + RS256 OIDC', appUrl: '/staj-app', redirectUri: '/staj-app/callback', status: 'Aktif', isLiveImplemented: true, maintenanceMsg: '' },
            { id: 'app-2', code: 'mezuniyet-otomasyonu', name: 'Mezuniyet Otomasyonu', desc: 'Mezuniyet süreç başlatma, AKTS/transkript kontrolü ve ilişik kesme sistemi.', tech: 'Node.js + MongoDB', appUrl: 'https://mezuniyet.tf.selcuk.edu.tr', redirectUri: 'https://mezuniyet.tf.selcuk.edu.tr/callback', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
            { id: 'app-3', code: 'iskur-genclik', name: 'İŞKUR Gençlik Programı', desc: 'Kısmi zamanlı öğrenci başvurusu, günlük devam girişi ve aylık SGK puantaj sistemi.', tech: 'PHP 8 + MySQL', appUrl: 'https://iskur.tf.selcuk.edu.tr', redirectUri: 'https://iskur.tf.selcuk.edu.tr/callback', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
            { id: 'app-4', code: 'lisans-projeleri', name: 'Lisans Projeleri Takip Sistemi', desc: 'Bitirme projesi konu seçimi, danışman eşleştirme ve jüri değerlendirme portalı.', tech: 'Node.js + MongoDB', appUrl: 'https://projeler.tf.selcuk.edu.tr', redirectUri: 'https://projeler.tf.selcuk.edu.tr/callback', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
            { id: 'app-5', code: 'bolum-kurul', name: 'Bölüm Kurul Karar Otomasyonu', desc: 'Bölüm kurul gündem maddeleri, dijital toplantı oylaması ve karar tutanak arşivi.', tech: 'ASP.NET Core + MSSQL', appUrl: 'https://kurul.tf.selcuk.edu.tr', redirectUri: 'https://kurul.tf.selcuk.edu.tr/signin-oidc', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
            { id: 'app-6', code: 'etik-kurul', name: 'Etik Kurul Otomasyonu', desc: 'Akademik araştırma ve lisansüstü tez projeleri etik kurul başvuru portalı.', tech: 'ASP.NET Core + MSSQL', appUrl: 'https://etikkurul.tf.selcuk.edu.tr', redirectUri: 'https://etikkurul.tf.selcuk.edu.tr/signin-oidc', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
            { id: 'app-7', code: 'mudek-otomasyonu', name: 'MÜDEK Değerlendirme Otomasyonu', desc: 'Program çıktıları (PÇ), ders değerlendirme dosyaları ve akreditasyon sistemi.', tech: 'ASP.NET Core + MSSQL', appUrl: 'https://mudek.tf.selcuk.edu.tr', redirectUri: 'https://mudek.tf.selcuk.edu.tr/signin-oidc', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
            { id: 'app-8', code: 'ders-programi', name: 'Ders Programı & Sınav Takvimi', desc: 'Haftalık ders çizelgesi, derslik çakışma kontrolü ve sınav gözetmenlik planlama.', tech: 'ASP.NET Core + MSSQL', appUrl: 'https://dersprogrami.tf.selcuk.edu.tr', redirectUri: 'https://dersprogrami.tf.selcuk.edu.tr/signin-oidc', status: 'Bakımda', isLiveImplemented: false, maintenanceMsg: '2026–2027 Güz Yarıyılı sınav salonu kapasite güncellemesi yapılmaktadır.' },
            { id: 'app-9', code: 'laboratuvar-envanter', name: 'Laboratuvar Envanter & Zimmet', desc: 'Bölüm laboratuvar cihaz zimmetleme ve deney salonu rezervasyon portalı.', tech: 'Node.js + MongoDB', appUrl: 'https://lab.tf.selcuk.edu.tr', redirectUri: 'https://lab.tf.selcuk.edu.tr/callback', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' }
        ],
        announcements: [
            { id: 'duy-1', title: 'Selçuk Üniversitesi Test API Entegrasyonu Aktif', body: 'Kimlik doğrulama işlemleri doğrudan tf.selcuk.edu.tr/testapi/hesap/dogrula servisi üzerinden gerçekleştirilmektedir.', type: 'info', active: true, date: '04.12.2026 16:40' },
            { id: 'duy-2', title: 'Ders Programı Otomasyonu Planlı Bakım Bildirimi', body: 'Sınav takvimi salon eşleştirmeleri nedeniyle Ders Programı modülü kısa süreli bakım modundadır.', type: 'warning', active: true, date: '03.12.2026 16:30' }
        ],
        activeSessions: [],
        auditLogs: [
            { id: 1001, time: '04.12.2026 08:00:00', category: 'ADMIN', user: 'sistem', kullaniciId: 'SYSTEM', action: 'OIDC_JWKS_READY', detail: 'RS256 imza anahtarı ve Üniversite Test API bağlantısı hazır.', ip: '127.0.0.1', success: true }
        ],
        stajDb: {
            applications: [
                {
                    id: 'STJ-2026-001',
                    kullaniciId: 'SU-OGR-240234020',
                    ogrenciAdi: 'Nur Yıldız',
                    ogrenciNo: '240234020',
                    bolumKodu: 'BM',
                    kurumAdi: 'ASELSAN Konya Silah Sistemleri A.Ş.',
                    stajTuru: 'Zorunlu Yazılım Stajı (20 İş Günü)',
                    baslangic: '06.07.2026',
                    bitis: '03.08.2026',
                    durum: 'Onaylandı',
                    donemSonuNotu: 'Devam Ediyor'
                }
            ],
            notebooks: [
                {
                    id: 'DEF-101',
                    stajId: 'STJ-2026-001',
                    kullaniciId: 'SU-OGR-240234020',
                    ogrenciAdi: 'Nur Yıldız',
                    bolumKodu: 'BM',
                    gunNo: 1,
                    tarih: '06.07.2026',
                    konu: 'Gömülü Linux ortam kurulumu ve C++ birim test mimarisi',
                    durum: 'Onaylandı'
                }
            ]
        }
    };
}

function loadDatabase() {
    try {
        if (fs.existsSync(DB_FILE)) {
            const parsed = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
            if (parsed && Array.isArray(parsed.users) && Array.isArray(parsed.applications)) {
                if (!parsed.loginAttempts) parsed.loginAttempts = {};
                return parsed;
            }
        }
    } catch {}
    const seed = createSeedDatabase();
    saveDatabase(seed);
    return seed;
}

function saveDatabase(data) {
    try {
        fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf8');
    } catch (err) {
        console.error('DB yazma hatası:', err.message);
    }
}

let db = loadDatabase();

// =========================================================================
// 3. CAPTCHA, RATE LIMITER & YARDIMCI FONKSİYONLAR
// =========================================================================
const captchaStore = new Map();
const ipRateMap = new Map();

function generateCaptcha() {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    let code = '';
    for (let i = 0; i < 5; i++) {
        code += chars[crypto.randomInt(0, chars.length)];
    }
    const captchaId = crypto.randomBytes(12).toString('hex');
    captchaStore.set(captchaId, { code, expiresAt: Date.now() + 5 * 60 * 1000 });

    if (captchaStore.size > 500) {
        const now = Date.now();
        for (const [k, v] of captchaStore.entries()) {
            if (v.expiresAt < now) captchaStore.delete(k);
        }
    }

    const lines = Array.from({ length: 5 }, () => {
        const x1 = crypto.randomInt(0, 180);
        const y1 = crypto.randomInt(0, 56);
        const x2 = crypto.randomInt(0, 180);
        const y2 = crypto.randomInt(0, 56);
        return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="#94a3b8" stroke-width="1.4" opacity="0.65"/>`;
    }).join('');

    const dots = Array.from({ length: 24 }, () => {
        const cx = crypto.randomInt(4, 176);
        const cy = crypto.randomInt(4, 52);
        return `<circle cx="${cx}" cy="${cy}" r="1.2" fill="#64748b" opacity="0.55"/>`;
    }).join('');

    const letters = code.split('').map((ch, idx) => {
        const x = 22 + idx * 31 + crypto.randomInt(-3, 4);
        const y = 37 + crypto.randomInt(-5, 6);
        const rot = crypto.randomInt(-18, 19);
        const colors = ['#0B2447', '#19376D', '#B45309', '#0F766E'];
        return `<text x="${x}" y="${y}" fill="${colors[idx % colors.length]}" font-family="monospace" font-size="24" font-weight="800" transform="rotate(${rot} ${x} ${y})">${ch}</text>`;
    }).join('');

    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="180" height="56" viewBox="0 0 180 56" style="background:#f1f5f9;border-radius:12px;">${lines}${dots}${letters}</svg>`;
    return { captchaId, svg };
}

function verifyCaptcha(captchaId, answer) {
    if (!captchaId || !answer) return false;
    const entry = captchaStore.get(captchaId);
    if (!entry) return false;
    captchaStore.delete(captchaId);
    if (Date.now() > entry.expiresAt) return false;
    return entry.code === String(answer).trim().toUpperCase();
}

function getClientIp(req) {
    const fwd = req.headers['x-forwarded-for'];
    if (fwd) return String(fwd).split(',')[0].trim();
    return req.socket?.remoteAddress?.replace('::ffff:', '') || '127.0.0.1';
}

function parseDeviceName(ua = '') {
    let browser = 'Tarayıcı';
    if (ua.includes('Edg/')) browser = 'Edge';
    else if (ua.includes('Chrome/')) browser = 'Chrome';
    else if (ua.includes('Firefox/')) browser = 'Firefox';
    else if (ua.includes('Safari/') && !ua.includes('Chrome')) browser = 'Safari';
    else if (ua.includes('curl')) browser = 'CLI';

    let os = 'Cihaz';
    if (ua.includes('Windows')) os = 'Windows';
    else if (ua.includes('Mac OS')) os = 'macOS';
    else if (ua.includes('Android')) os = 'Android';
    else if (ua.includes('iPhone') || ua.includes('iPad')) os = 'iOS';
    else if (ua.includes('Linux')) os = 'Linux';

    return `${browser} • ${os}`;
}

function nowStamp() {
    const d = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    return `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function addAuditLog(category, user, kullaniciId, action, detail, success = true, ip = '127.0.0.1') {
    db.auditLogs.unshift({
        id: Date.now() + Math.floor(Math.random() * 1000),
        time: nowStamp(),
        category,
        user,
        kullaniciId: kullaniciId || '-',
        action,
        detail,
        ip,
        success
    });
    if (db.auditLogs.length > 300) db.auditLogs.pop();
    saveDatabase(db);
}

function getEscalationMinutes(failedCount) {
    const idx = Math.min(Math.max(0, failedCount - 3), ESCALATION_MINUTES.length - 1);
    return ESCALATION_MINUTES[idx];
}

function formatDurationText(minutes) {
    if (minutes >= 10080) return '1 hafta';
    if (minutes >= 1440) return `${Math.round(minutes / 1440)} gün`;
    if (minutes >= 60) return `${Math.round(minutes / 60)} saat`;
    return `${minutes} dakika`;
}

function generateOtpCode() {
    return String(crypto.randomInt(100000, 999999));
}

function parseJsonBody(req) {
    return new Promise((resolve) => {
        let data = '';
        req.on('data', chunk => {
            data += chunk;
            if (data.length > 2e6) req.destroy();
        });
        req.on('end', () => {
            try { resolve(data ? JSON.parse(data) : {}); }
            catch { resolve({}); }
        });
    });
}

function parseCookies(req) {
    const list = {};
    const rc = req.headers.cookie;
    if (!rc) return list;
    rc.split(';').forEach((cookie) => {
        const idx = cookie.indexOf('=');
        if (idx > -1) {
            list[cookie.slice(0, idx).trim()] = decodeURIComponent(cookie.slice(idx + 1).trim());
        }
    });
    return list;
}

function sendJson(res, statusCode, obj, extraHeaders = {}) {
    res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders });
    res.end(JSON.stringify(obj));
}

function getAttemptState(emailLower) {
    if (!db.loginAttempts[emailLower]) {
        db.loginAttempts[emailLower] = {
            failedAttempts: 0,
            cooldownUntil: null,
            unlockOtp: null,
            unlockAttempts: 0,
            hardLocked: false
        };
    }
    return db.loginAttempts[emailLower];
}

function sanitizeUser(u) {
    const att = db.loginAttempts[u.kurumsalEposta.toLowerCase()] || {};
    return {
        kullaniciId: u.kullaniciId,
        username: u.username,
        adSoyad: u.adSoyad,
        kurumsalEposta: u.kurumsalEposta,
        birim: u.birim,
        birimKodu: u.birimKodu,
        temelTip: u.temelTip,
        isSsoAdmin: u.isSsoAdmin,
        unvan: u.unvan,
        is2FAEnabled: Boolean(u.is2FAEnabled),
        failedAttempts: att.failedAttempts || 0,
        remainingMinutes: att.cooldownUntil && att.cooldownUntil > Date.now() ? Math.ceil((att.cooldownUntil - Date.now()) / 60000) : 0,
        hardLocked: Boolean(att.hardLocked),
        profiller: u.profiller
    };
}

function getValidSession(req) {
    const cookies = parseCookies(req);
    const sess = verifyRs256Jwt(cookies.sso_session);
    if (!sess || !sess.sid) return null;
    const exists = db.activeSessions.some(s => s.sessionId === sess.sid);
    return exists ? sess : null;
}

function requireAdmin(req, res) {
    const sess = getValidSession(req);
    if (!sess || !sess.is_sso_admin) {
        sendJson(res, 403, { ok: false, hata: 'Bu işlem için SSO Admin yetkisi gereklidir.' });
        return null;
    }
    return sess;
}

function isAllowedRedirectUri(uri) {
    if (!uri) return false;
    const str = String(uri).trim();
    if (str.startsWith('/') && !str.startsWith('//')) return true;
    try {
        const parsed = new URL(str);
        return db.applications.some(a => {
            try {
                return (a.redirectUri && new URL(a.redirectUri).origin === parsed.origin) ||
                       (a.appUrl && a.appUrl.startsWith('http') && new URL(a.appUrl).origin === parsed.origin);
            } catch {
                return false;
            }
        });
    } catch {
        return false;
    }
}

// =========================================================================
// 4. GERÇEK ÜNİVERSİTE TEST API BAĞLANTISI (tf.selcuk.edu.tr/testapi)
// =========================================================================
const OFFLINE_FALLBACK_ACCOUNTS = {
    'ekaraca@selcuk.edu.tr': 'Danisman2026!',
    'rcoskun@selcuk.edu.tr': 'Sedir77!',
    '202633001@ogr.selcuk.edu.tr': 'Ogrenci2026!',
    '240234020@ogr.selcuk.edu.tr': 'Deniz26-'
};

async function verifyWithRealUniversityApi(eposta, sifre) {
    const cleanEmail = String(eposta || '').trim().toLowerCase();

    // SSO yerel admin hesabı (Test API'de yer almadığı için yerel kontrol)
    if (cleanEmail === 'sso.admin@selcuk.edu.tr' || cleanEmail === 'admin' || cleanEmail === 'su-adm-9001') {
        const adminUser = db.users.find(u => u.isSsoAdmin);
        return {
            dogrulandi: Boolean(adminUser && adminUser.localPassword === String(sifre || '')),
            source: 'SSO Yerel Admin',
            eposta: 'sso.admin@selcuk.edu.tr'
        };
    }

    try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 5000);
        const resp = await fetch(`${UNIV_API_BASE}/hesap/dogrula`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ eposta: cleanEmail, sifre: String(sifre || '') }),
            signal: controller.signal
        });
        clearTimeout(timer);
        if (!resp.ok) {
            throw new Error(`HTTP ${resp.status}`);
        }
        const data = await resp.json();
        if (typeof data?.dogrulandi !== 'boolean') {
            throw new Error('Geçersiz API yanıt biçimi');
        }
        return {
            dogrulandi: data.dogrulandi === true,
            source: `Selçuk Test API (${UNIV_API_BASE}/hesap/dogrula)`,
            eposta: cleanEmail
        };
    } catch (err) {
        // Ağ erişimi olmayan ortamlarda yedek test doğrulaması
        const fallbackPass = OFFLINE_FALLBACK_ACCOUNTS[cleanEmail];
        return {
            dogrulandi: Boolean(fallbackPass && fallbackPass === String(sifre || '')),
            source: 'Çevrimdışı Test Yedeği',
            eposta: cleanEmail
        };
    }
}

async function resolveOrProvisionUser(eposta) {
    const cleanEmail = String(eposta || '').trim().toLowerCase();
    let user = db.users.find(u => u.kurumsalEposta.toLowerCase() === cleanEmail);
    if (user) return user;

    // İlk kez giriş yapan gerçek Test API kullanıcısını otomatik profille
    const localPart = cleanEmail.split('@')[0];
    const isStudent = cleanEmail.endsWith('@ogr.selcuk.edu.tr');

    let studentInfo = null;
    if (isStudent) {
        try {
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), 4000);
            const resp = await fetch(`${UNIV_API_BASE}/ogrenci/${encodeURIComponent(localPart)}`, { signal: controller.signal });
            clearTimeout(timer);
            if (resp.ok) studentInfo = await resp.json();
        } catch {}
    }

    const adSoyad = studentInfo?.ad_soyad || studentInfo?.adSoyad || localPart.toUpperCase();
    const bolumAdi = studentInfo?.bolum || 'Bilgisayar Mühendisliği Bölümü';
    const sinif = studentInfo?.sinif ? `${studentInfo.sinif}. Sınıf` : (isStudent ? 'Lisans Öğrencisi' : 'Üniversite Personeli');

    user = {
        kullaniciId: isStudent ? `SU-OGR-${localPart}` : `SU-PRS-${localPart}`,
        username: localPart,
        adSoyad,
        kurumsalEposta: cleanEmail,
        birim: `Teknoloji Fakültesi • ${bolumAdi}`,
        birimKodu: 'BM',
        temelTip: isStudent ? 'OGRENCI' : 'AKADEMISYEN',
        isSsoAdmin: false,
        unvan: sinif,
        is2FAEnabled: false,
        profiller: [
            {
                profilId: `P-${localPart}`,
                bolumKodu: 'BM',
                bolumAdi,
                rolAdi: isStudent ? 'Öğrenci' : 'Akademisyen / Personel',
                ogrenciNo: localPart,
                tur: isStudent ? 'ANADAL' : 'PERSONEL',
                sinif,
                appRoles: isStudent
                    ? [
                        { appCode: 'staj-otomasyonu', role: 'BM Stajyer Öğrenci' },
                        { appCode: 'ders-programi', role: 'Öğrenci' },
                        { appCode: 'mezuniyet-otomasyonu', role: 'Öğrenci' }
                    ]
                    : [
                        { appCode: 'staj-otomasyonu', role: 'Staj Komisyon Üyesi' },
                        { appCode: 'bolum-kurul', role: 'Kurul Üyesi' },
                        { appCode: 'lisans-projeleri', role: 'Proje Danışmanı' }
                    ]
            }
        ]
    };

    db.users.push(user);
    saveDatabase(db);
    return user;
}

// =========================================================================
// 5. STAJ OTOMASYONU ALT UYGULAMASI (stajOtomasyonu.js)
// =========================================================================
let stajModule = null;
for (const candidate of ['./stajOtomasyonu.js', './stajotomasyonu.js']) {
    const fullPath = path.join(__dirname, candidate);
    if (fs.existsSync(fullPath)) {
        stajModule = require(fullPath);
        break;
    }
}

const handleStajRequest = stajModule?.createStajHandler
    ? stajModule.createStajHandler({
        getDb: () => db,
        saveDatabase,
        verifyRs256Jwt,
        addAuditLog,
        getClientIp,
        parseJsonBody,
        parseCookies,
        sendJson,
        nowStamp,
        onSingleLogout: (req) => {
            const sess = getValidSession(req);
            if (sess) {
                db.activeSessions = db.activeSessions.filter(s => s.sessionId !== sess.sid);
                addAuditLog('AUTH', sess.username, sess.sub, 'SINGLE_SIGN_OUT', 'Staj Otomasyonu üzerinden merkezi çıkış yapıldı.', true, getClientIp(req));
            }
        }
    })
    : async (req, res) => {
        res.writeHead(503, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<h3>stajOtomasyonu.js dosyası sunucuda bulunamadı.</h3>');
    };

// =========================================================================
// 6. MERKEZİ SSO SUNUCUSU
// =========================================================================
const ssoServer = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;
    const clientIp = getClientIp(req);

    if (pathname === '/staj-app' || pathname.startsWith('/staj-app/')) {
        return handleStajRequest(req, res, true);
    }

    if (req.method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, JWKS_PAYLOAD);
    }

    if (req.method === 'POST' && pathname === '/api/sso/verify-token') {
        const body = await parseJsonBody(req);
        const payload = verifyRs256Jwt(body.token);
        if (!payload) return sendJson(res, 401, { valid: false, hata: 'Geçersiz veya süresi dolmuş JWT.' });
        return sendJson(res, 200, { valid: true, claims: payload });
    }

    if (req.method === 'GET' && pathname === '/api/sso/captcha') {
        return sendJson(res, 200, generateCaptcha());
    }

    if (req.method === 'GET' && pathname === '/api/sso/bootstrap') {
        const activeSession = getValidSession(req);
        const currentUserObj = activeSession
            ? db.users.find(u => u.kullaniciId === activeSession.sub)
            : null;

        let univApiOnline = false;
        try {
            const hc = new AbortController();
            const ht = setTimeout(() => hc.abort(), 2000);
            const hr = await fetch(`${UNIV_API_BASE}/health`, { signal: hc.signal });
            clearTimeout(ht);
            univApiOnline = hr.ok;
        } catch {}

        const bootRate = ipRateMap.get(clientIp);
        return sendJson(res, 200, {
            univApiBase: UNIV_API_BASE,
            univApiOnline,
            captchaRequired: Boolean(bootRate && bootRate.failStreak >= 3),
            currentSession: activeSession,
            currentUser: currentUserObj ? sanitizeUser(currentUserObj) : null,
            mySessions: currentUserObj ? db.activeSessions.filter(s => s.kullaniciId === currentUserObj.kullaniciId) : [],
            applications: db.applications,
            announcements: db.announcements,
            auditLogs: currentUserObj?.isSsoAdmin ? db.auditLogs : []
        });
    }

    // Giriş İşlemi -> Gerçek Test API (/hesap/dogrula) + CAPTCHA + 3 Hata Kilit + Artırımlı Ceza
    if (req.method === 'POST' && pathname === '/api/sso/login') {
        const now = Date.now();
        let rateEntry = ipRateMap.get(clientIp) || { timestamps: [], blockedUntil: null, failStreak: 0 };

        if (rateEntry.blockedUntil && rateEntry.blockedUntil > now) {
            const remMin = Math.ceil((rateEntry.blockedUntil - now) / 60000);
            return sendJson(res, 429, {
                dogrulandi: false,
                botBlocked: true,
                mesaj: `Çok fazla istek tespit edildi (Bot Koruması). IP adresiniz ${remMin} dakika süreyle engellendi.`
            });
        }

        rateEntry.timestamps = rateEntry.timestamps.filter(t => now - t < 60000);
        rateEntry.timestamps.push(now);
        if (rateEntry.timestamps.length > 20) {
            rateEntry.blockedUntil = now + 5 * 60 * 1000;
            ipRateMap.set(clientIp, rateEntry);
            addAuditLog('SECURITY', 'bot-koruma', '-', 'BOT_RATE_LIMIT_BLOCK', `1 dakikada 20'den fazla giriş isteği (${clientIp}).`, false, clientIp);
            return sendJson(res, 429, {
                dogrulandi: false,
                botBlocked: true,
                mesaj: 'Çok fazla istek tespit edildi. Bot koruması nedeniyle 5 dakika engellendiniz.'
            });
        }
        ipRateMap.set(clientIp, rateEntry);

        const body = await parseJsonBody(req);
        const rawIdentifier = String(body.kullaniciAdi || '').trim();
        const password = String(body.sifre || '');
        const cleanEmail = rawIdentifier.toLowerCase();

        if (!cleanEmail || !password) {
            return sendJson(res, 400, { dogrulandi: false, mesaj: 'E-posta ve parola zorunludur.' });
        }

        const att = getAttemptState(cleanEmail);

        // 1) Kalıcı veya süreli kilit kontrolü
        if (att.hardLocked || (att.cooldownUntil && att.cooldownUntil > now)) {
            const remMin = att.cooldownUntil ? Math.max(1, Math.ceil((att.cooldownUntil - now) / 60000)) : 10080;
            if (!att.hardLocked && !att.unlockOtp) att.unlockOtp = generateOtpCode();
            saveDatabase(db);
            return sendJson(res, 423, {
                dogrulandi: false,
                locked: true,
                hardLocked: Boolean(att.hardLocked),
                beklemeDakika: remMin,
                beklemeMetni: formatDurationText(remMin),
                kurumsalEposta: cleanEmail,
                kullaniciId: cleanEmail,
                demoUnlockCode: att.hardLocked ? null : att.unlockOtp,
                captchaRequired: true,
                mesaj: att.hardLocked
                    ? 'Hesabınız 8+ kez üst üste hatalı deneme nedeniyle kalıcı güvenlik kilidine alındı. Yalnızca SSO Admin tarafından açılabilir.'
                    : `Hesabınız üst üste hatalı denemeler nedeniyle kilitli (${formatDurationText(remMin)} kaldı). E-postanıza gelen kodla kilidi açabilir veya sürenin dolmasını bekleyebilirsiniz.`
            });
        }

        // 2) CAPTCHA kontrolü: 2. denemeden itibaren zorunlu
        const needsCaptcha = Boolean(att.failedAttempts >= 1 || rateEntry.failStreak >= 3 || body.requireCaptcha);
        if (needsCaptcha && !verifyCaptcha(body.captchaId, body.captchaAnswer)) {
            return sendJson(res, 400, {
                dogrulandi: false,
                captchaRequired: true,
                mesaj: 'Güvenlik resmi (CAPTCHA) kodu hatalı veya eksik. Lütfen resimdeki karakterleri giriniz.'
            });
        }

        // 3) Gerçek Üniversite API doğrulaması (POST /hesap/dogrula)
        const apiResult = await verifyWithRealUniversityApi(cleanEmail, password);

        if (!apiResult.dogrulandi) {
            rateEntry.failStreak += 1;
            ipRateMap.set(clientIp, rateEntry);

            att.failedAttempts += 1;
            const count = att.failedAttempts;

            if (count >= 3) {
                const waitMinutes = getEscalationMinutes(count);
                att.cooldownUntil = now + waitMinutes * 60 * 1000;
                if (count >= 8) {
                    att.hardLocked = true;
                    att.unlockOtp = null;
                } else {
                    att.unlockOtp = generateOtpCode();
                    att.unlockAttempts = 0;
                }

                addAuditLog(
                    'SECURITY',
                    cleanEmail,
                    cleanEmail,
                    count === 3 ? 'LOCKOUT_3_ATTEMPTS' : (att.hardLocked ? 'HARD_LOCKED_8_ATTEMPTS' : 'LOCKOUT_ESCALATED'),
                    `Üst üste ${count}. hatalı şifre (${apiResult.source}). ${att.hardLocked ? 'Kalıcı kilit uygulandı.' : `Bekleme: ${formatDurationText(waitMinutes)}. Kod: ${att.unlockOtp}`}`,
                    false,
                    clientIp
                );

                return sendJson(res, 423, {
                    dogrulandi: false,
                    locked: true,
                    hardLocked: Boolean(att.hardLocked),
                    hataliDeneme: count,
                    beklemeDakika: waitMinutes,
                    beklemeMetni: formatDurationText(waitMinutes),
                    kurumsalEposta: cleanEmail,
                    kullaniciId: cleanEmail,
                    demoUnlockCode: att.hardLocked ? null : att.unlockOtp,
                    captchaRequired: true,
                    mesaj: att.hardLocked
                        ? `Üst üste ${count}. hatalı deneme! Hesap kalıcı olarak kilitlendi; yalnızca SSO Admin kilidi açabilir.`
                        : `Üst üste ${count}. hatalı deneme! Hesap ${formatDurationText(waitMinutes)} kilitlendi ve ${cleanEmail} adresine doğrulama kodu gönderildi.`,
                    auditLogs: db.auditLogs
                });
            }

            saveDatabase(db);
            return sendJson(res, 401, {
                dogrulandi: false,
                hataliDeneme: count,
                captchaRequired: true,
                mesaj: `E-posta veya parola hatalı (${count}/3 deneme — sonraki denemede CAPTCHA zorunludur).`
            });
        }

        // 4) Başarılı doğrulama -> Sayaçları temizle, kullanıcı profilini çöz
        delete db.loginAttempts[cleanEmail];
        rateEntry.failStreak = 0;
        ipRateMap.set(clientIp, rateEntry);

        const user = await resolveOrProvisionUser(apiResult.eposta);

        if (user.is2FAEnabled) {
            const pendingToken = signRs256Jwt({
                type: '2fa_pending',
                sub: user.kullaniciId,
                exp: Math.floor(Date.now() / 1000) + 300
            });
            return sendJson(
                res,
                200,
                {
                    ok: true,
                    dogrulandi: true,
                    requires2FA: true,
                    apiSource: apiResult.source,
                    user: sanitizeUser(user)
                },
                { 'Set-Cookie': `sso_2fa_pending=${pendingToken}; Path=/; HttpOnly; SameSite=Lax` }
            );
        }

        const sessionId = `sess-${crypto.randomBytes(8).toString('hex')}`;
        const deviceName = parseDeviceName(req.headers['user-agent'] || '');
        const sessionToken = signRs256Jwt({
            iss: 'https://sso.tf.selcuk.edu.tr',
            sid: sessionId,
            sub: user.kullaniciId,
            username: user.username,
            name: user.adSoyad,
            email: user.kurumsalEposta,
            is_sso_admin: Boolean(user.isSsoAdmin),
            exp: Math.floor(Date.now() / 1000) + 3600 * 8
        });

        db.activeSessions.unshift({
            sessionId,
            kullaniciId: user.kullaniciId,
            username: user.username,
            adSoyad: user.adSoyad,
            device: deviceName,
            ip: clientIp,
            loginTime: nowStamp().slice(0, 16)
        });
        addAuditLog('AUTH', user.kurumsalEposta, user.kullaniciId, 'UNIV_API_AUTH_OK', `${apiResult.source} doğrulaması başarılı (${deviceName}).`, true, clientIp);

        return sendJson(
            res,
            200,
            {
                ok: true,
                dogrulandi: true,
                requires2FA: false,
                apiSource: apiResult.source,
                user: sanitizeUser(user),
                mySessions: db.activeSessions.filter(s => s.kullaniciId === user.kullaniciId),
                auditLogs: user.isSsoAdmin ? db.auditLogs : []
            },
            { 'Set-Cookie': `sso_session=${sessionToken}; Path=/; HttpOnly; SameSite=Lax` }
        );
    }

    // 2FA Doğrulama
    if (req.method === 'POST' && pathname === '/api/sso/verify-2fa') {
        const cookies = parseCookies(req);
        const pending = verifyRs256Jwt(cookies.sso_2fa_pending);
        if (!pending || pending.type !== '2fa_pending') {
            return sendJson(res, 401, { ok: false, hata: '2FA doğrulama süresi dolmuş. Lütfen tekrar giriş yapın.' });
        }

        const user = db.users.find(u => u.kullaniciId === pending.sub);
        if (!user) return sendJson(res, 404, { ok: false, hata: 'Kullanıcı bulunamadı.' });

        const body = await parseJsonBody(req);
        const code = String(body.code || '').trim();
        const method = body.method === 'totp' ? 'totp' : 'email';
        const valid = (method === 'email' && code === '482915') || (method === 'totp' && code === '123456');

        if (!valid) {
            addAuditLog('SECURITY', user.kurumsalEposta, user.kullaniciId, '2FA_FAILED', `Hatalı 2FA kodu (${method}).`, false, clientIp);
            return sendJson(res, 400, { ok: false, hata: `Hatalı doğrulama kodu (Demo: ${method === 'email' ? '482915' : '123456'}).` });
        }

        const sessionId = `sess-${crypto.randomBytes(8).toString('hex')}`;
        const deviceName = parseDeviceName(req.headers['user-agent'] || '');
        const sessionToken = signRs256Jwt({
            iss: 'https://sso.tf.selcuk.edu.tr',
            sid: sessionId,
            sub: user.kullaniciId,
            username: user.username,
            name: user.adSoyad,
            email: user.kurumsalEposta,
            is_sso_admin: Boolean(user.isSsoAdmin),
            exp: Math.floor(Date.now() / 1000) + 3600 * 8
        });

        db.activeSessions.unshift({
            sessionId,
            kullaniciId: user.kullaniciId,
            username: user.username,
            adSoyad: user.adSoyad,
            device: deviceName,
            ip: clientIp,
            loginTime: nowStamp().slice(0, 16)
        });
        addAuditLog('AUTH', user.kurumsalEposta, user.kullaniciId, '2FA_VERIFIED', `2FA doğrulandı (${method}) ve oturum açıldı.`, true, clientIp);

        return sendJson(
            res,
            200,
            {
                ok: true,
                user: sanitizeUser(user),
                mySessions: db.activeSessions.filter(s => s.kullaniciId === user.kullaniciId),
                auditLogs: user.isSsoAdmin ? db.auditLogs : []
            },
            {
                'Set-Cookie': [
                    `sso_session=${sessionToken}; Path=/; HttpOnly; SameSite=Lax`,
                    'sso_2fa_pending=; Path=/; Max-Age=0'
                ]
            }
        );
    }

    // E-posta koduyla kilidi erken açma
    if (req.method === 'POST' && pathname === '/api/sso/unlock-with-code') {
        const body = await parseJsonBody(req);
        const key = String(body.kullaniciId || '').trim().toLowerCase();
        const att = db.loginAttempts[key];
        if (!att) return sendJson(res, 404, { ok: false, hata: 'Kilit kaydı bulunamadı.' });
        if (att.hardLocked) return sendJson(res, 423, { ok: false, hata: 'Hesap kalıcı kilitli; yalnızca Admin açabilir.' });
        if (!att.unlockOtp) return sendJson(res, 400, { ok: false, hata: 'Aktif kilit açma kodu bulunmuyor.' });

        if (String(body.code || '').trim() !== String(att.unlockOtp)) {
            att.unlockAttempts = (att.unlockAttempts || 0) + 1;
            if (att.unlockAttempts >= 3) {
                att.unlockOtp = null;
                addAuditLog('SECURITY', key, key, 'UNLOCK_CODE_EXHAUSTED', 'Kilit açma kodu 3 kez yanlış girildi; kod iptal edildi.', false, clientIp);
                return sendJson(res, 423, { ok: false, hata: 'Kilit açma kodu 3 kez hatalı girildiği için iptal edildi.' });
            }
            saveDatabase(db);
            return sendJson(res, 400, { ok: false, hata: `Kilit açma kodu hatalı (${att.unlockAttempts}/3).` });
        }

        att.cooldownUntil = null;
        att.unlockOtp = null;
        att.unlockAttempts = 0;
        addAuditLog('SECURITY', key, key, 'UNLOCKED_WITH_EMAIL_CODE', `${key} kilit açma kodu doğrulandı.`, true, clientIp);
        return sendJson(res, 200, { ok: true, mesaj: 'Kilit açıldı. Şimdi doğru şifrenizle giriş yapabilirsiniz.' });
    }

    // Bireysel 2FA Açma / Kapama (kapatırken şifre ve 2FA kodu doğrulanır)
    if (req.method === 'POST' && pathname === '/api/sso/toggle-2fa') {
        const sess = getValidSession(req);
        if (!sess) return sendJson(res, 401, { ok: false, hata: 'Oturum bulunamadı.' });

        const user = db.users.find(u => u.kullaniciId === sess.sub);
        if (!user) return sendJson(res, 404, { ok: false, hata: 'Kullanıcı bulunamadı.' });

        const body = await parseJsonBody(req);
        const enable = Boolean(body.enable);

        if (!enable) {
            const checkPass = await verifyWithRealUniversityApi(user.kurumsalEposta, body.password);
            if (!checkPass.dogrulandi) {
                return sendJson(res, 400, { ok: false, hata: '2FA kapatmak için mevcut şifrenizi doğru girmelisiniz.' });
            }
            const code = String(body.code || '').trim();
            if (code !== '482915' && code !== '123456') {
                return sendJson(res, 400, { ok: false, hata: '2FA kapatmak için geçerli doğrulama kodunu girmelisiniz (Demo: 482915).' });
            }
        }

        user.is2FAEnabled = enable;
        addAuditLog('AUTH', user.kurumsalEposta, user.kullaniciId, enable ? '2FA_ENABLED' : '2FA_DISABLED', `Kullanıcı 2FA korumasını ${enable ? 'aktif etti' : 'kapattı'}.`, true, clientIp);
        return sendJson(res, 200, { ok: true, user: sanitizeUser(user) });
    }

    // Kullanıcının Kendi Cihaz Oturumlarını Kapatması
    if (req.method === 'POST' && pathname === '/api/sso/revoke-session') {
        const sess = getValidSession(req);
        if (!sess) return sendJson(res, 401, { ok: false, hata: 'Oturum bulunamadı.' });

        const body = await parseJsonBody(req);
        if (body.revokeAllOthers) {
            db.activeSessions = db.activeSessions.filter(s => s.kullaniciId !== sess.sub || s.sessionId === sess.sid);
            addAuditLog('AUTH', sess.username, sess.sub, 'OTHER_SESSIONS_REVOKED', 'Diğer tüm cihaz oturumları sonlandırıldı.', true, clientIp);
        } else if (body.sessionId) {
            db.activeSessions = db.activeSessions.filter(s => !(s.kullaniciId === sess.sub && s.sessionId === body.sessionId));
            addAuditLog('AUTH', sess.username, sess.sub, 'SESSION_REVOKED', `Oturum sonlandırıldı (${body.sessionId}).`, true, clientIp);
        }

        saveDatabase(db);
        return sendJson(res, 200, { ok: true, mySessions: db.activeSessions.filter(s => s.kullaniciId === sess.sub) });
    }

    // Alt Otomasyona Şifresiz Geçiş
    if (req.method === 'POST' && pathname === '/api/sso/issue-app-token') {
        const sess = getValidSession(req);
        if (!sess) return sendJson(res, 401, { ok: false, hata: 'SSO oturumunuz geçersiz.' });

        const body = await parseJsonBody(req);
        const app = db.applications.find(a => a.code === body.appCode || a.id === body.appId);
        const user = db.users.find(u => u.kullaniciId === sess.sub);
        if (!app || !user) return sendJson(res, 404, { ok: false, hata: 'Uygulama veya kullanıcı bulunamadı.' });
        if (app.status !== 'Aktif') return sendJson(res, 403, { ok: false, hata: `${app.name} şu anda "${app.status}" durumundadır.` });

        const profil = user.profiller.find(p => p.profilId === body.profilId) || user.profiller[0];
        const roleObj = (profil?.appRoles || []).find(r => r.appCode === app.code);
        if (!user.isSsoAdmin && !roleObj) {
            return sendJson(res, 403, { ok: false, hata: `Aktif rolünüz (${profil?.rolAdi}) ile ${app.name} sistemine erişim yetkiniz yok.` });
        }

        if (body.customRedirectUri && !isAllowedRedirectUri(body.customRedirectUri)) {
            return sendJson(res, 400, { ok: false, hata: 'Geçersiz yönlendirme adresi.' });
        }

        const token = signRs256Jwt({
            iss: 'https://sso.tf.selcuk.edu.tr',
            sub: user.kullaniciId,
            name: user.adSoyad,
            email: user.kurumsalEposta,
            app_role: roleObj?.role || 'SSO Sistem Yöneticisi',
            profil_id: profil?.profilId || null,
            bolum_kodu: profil?.bolumKodu || user.birimKodu,
            ogrenci_no: profil?.ogrenciNo || null,
            is_super_admin: Boolean(user.isSsoAdmin),
            aud: app.code,
            exp: Math.floor(Date.now() / 1000) + 900
        });

        const callbackBase = body.customRedirectUri || app.redirectUri || app.appUrl;
        const joiner = callbackBase.includes('?') ? '&' : '?';
        const redirectUrl = `${callbackBase}${joiner}token=${encodeURIComponent(token)}`;

        addAuditLog('AUTH', user.kurumsalEposta, user.kullaniciId, 'SUBAPP_JWT_ISSUED', `${app.name} için RS256 bilet üretildi.`, true, clientIp);
        return sendJson(res, 200, { ok: true, token, redirectUrl, app, auditLogs: user.isSsoAdmin ? db.auditLogs : [] });
    }

    // Admin: Kullanıcı ve Kilit Listesi
    if (req.method === 'GET' && pathname === '/api/admin/user-sessions') {
        if (!requireAdmin(req, res)) return;
        const q = String(parsedUrl.searchParams.get('query') || '').trim().toLowerCase();

        // Hem kayıtlı kullanıcılar hem de kilitlenmiş e-postalar
        const list = db.users.map(u => ({
            ...sanitizeUser(u),
            activeSessions: db.activeSessions.filter(s => s.kullaniciId === u.kullaniciId)
        }));

        for (const [emailKey, att] of Object.entries(db.loginAttempts)) {
            if (!list.some(x => x.kurumsalEposta.toLowerCase() === emailKey)) {
                list.unshift({
                    kullaniciId: emailKey,
                    username: emailKey.split('@')[0],
                    adSoyad: emailKey,
                    kurumsalEposta: emailKey,
                    failedAttempts: att.failedAttempts || 0,
                    remainingMinutes: att.cooldownUntil && att.cooldownUntil > Date.now() ? Math.ceil((att.cooldownUntil - Date.now()) / 60000) : 0,
                    hardLocked: Boolean(att.hardLocked),
                    activeSessions: []
                });
            }
        }

        const matchedUsers = list.filter(u =>
            !q ||
            u.kullaniciId.toLowerCase().includes(q) ||
            u.kurumsalEposta.toLowerCase().includes(q) ||
            u.adSoyad.toLowerCase().includes(q)
        );
        return sendJson(res, 200, { matchedUsers });
    }

    // Admin: Kilit Açma ve Oturum Sonlandırma
    if (req.method === 'POST' && pathname === '/api/admin/revoke-user-sessions') {
        if (!requireAdmin(req, res)) return;
        const body = await parseJsonBody(req);
        const targetKey = String(body.kullaniciId || '').trim().toLowerCase();
        const targetUser = db.users.find(
            u => u.kullaniciId.toLowerCase() === targetKey || u.kurumsalEposta.toLowerCase() === targetKey
        );

        let closedCount = 0;
        if (targetUser && !body.unlockOnly) {
            const before = db.activeSessions.length;
            db.activeSessions = db.activeSessions.filter(s => s.kullaniciId !== targetUser.kullaniciId);
            closedCount = before - db.activeSessions.length;
        }

        const emailKey = targetUser ? targetUser.kurumsalEposta.toLowerCase() : targetKey;
        if (body.unlock || body.unlockOnly) {
            delete db.loginAttempts[emailKey];
        }

        addAuditLog(
            'ADMIN',
            'admin',
            targetUser ? targetUser.kullaniciId : emailKey,
            body.unlockOnly ? 'ADMIN_UNLOCKED_ACCOUNT' : 'ADMIN_REVOKED_SESSIONS',
            body.unlockOnly ? `${emailKey} hesabının kilidi admin tarafından açıldı.` : `${emailKey} için ${closedCount} oturum kapatıldı.`,
            true,
            clientIp
        );

        return sendJson(res, 200, { ok: true, closedCount, auditLogs: db.auditLogs });
    }

    // Admin: Otomasyon Ekle / Güncelle / Kaldır
    if (req.method === 'POST' && pathname === '/api/admin/applications') {
        if (!requireAdmin(req, res)) return;
        const body = await parseJsonBody(req);
        if (body.action === 'create') {
            const slug = String(body.name || 'yeni-otomasyon').toLowerCase().replace(/[^a-z0-9]+/g, '-');
            const appUrl = String(body.appUrl || `https://${slug}.tf.selcuk.edu.tr`).trim();
            const redirectUri = String(body.redirectUri || `${appUrl.replace(/\/$/, '')}/callback`).trim();
            db.applications.unshift({
                id: `app-${Date.now()}`,
                code: slug,
                name: String(body.name || 'Yeni Otomasyon').trim(),
                desc: String(body.desc || 'Fakülte bünyesine bağlanan otomasyon.').trim(),
                tech: String(body.tech || 'Node.js + RS256 OIDC').trim(),
                appUrl,
                redirectUri,
                status: 'Aktif',
                isLiveImplemented: false,
                maintenanceMsg: ''
            });
            addAuditLog('ADMIN', 'admin', 'SU-ADM-9001', 'APP_REGISTERED', `Yeni otomasyon eklendi: ${body.name} (${appUrl})`, true, clientIp);
        } else if (body.action === 'status') {
            const app = db.applications.find(a => a.id === body.id);
            if (app) {
                app.status = body.status;
                if (typeof body.maintenanceMsg === 'string') app.maintenanceMsg = body.maintenanceMsg;
                addAuditLog('ADMIN', 'admin', 'SU-ADM-9001', 'APP_STATUS_UPDATED', `"${app.name}" -> "${app.status}"`, true, clientIp);
            }
        } else if (body.action === 'delete') {
            const target = db.applications.find(a => a.id === body.id);
            db.applications = db.applications.filter(a => a.id !== body.id);
            addAuditLog('ADMIN', 'admin', 'SU-ADM-9001', 'APP_REMOVED', `"${target?.name || body.id}" otomasyonu kaldırıldı.`, true, clientIp);
        }
        return sendJson(res, 200, { ok: true, applications: db.applications, auditLogs: db.auditLogs });
    }

    // Admin: Duyuru Yönetimi
    if (req.method === 'POST' && pathname === '/api/admin/announcements') {
        if (!requireAdmin(req, res)) return;
        const body = await parseJsonBody(req);
        if (body.action === 'create') {
            db.announcements.unshift({
                id: `duy-${Date.now()}`,
                title: String(body.title || 'Sistem Duyurusu'),
                body: String(body.body || ''),
                type: String(body.type || 'info'),
                active: true,
                date: nowStamp().slice(0, 16)
            });
            addAuditLog('ADMIN', 'admin', 'SU-ADM-9001', 'ANNOUNCEMENT_CREATED', `Duyuru yayınlandı: "${body.title}"`, true, clientIp);
        } else if (body.action === 'toggle') {
            const d = db.announcements.find(x => x.id === body.id);
            if (d) { d.active = !d.active; saveDatabase(db); }
        } else if (body.action === 'delete') {
            db.announcements = db.announcements.filter(x => x.id !== body.id);
            addAuditLog('ADMIN', 'admin', 'SU-ADM-9001', 'ANNOUNCEMENT_DELETED', 'Bir sistem duyurusu kaldırıldı.', true, clientIp);
        }
        return sendJson(res, 200, { ok: true, announcements: db.announcements, auditLogs: db.auditLogs });
    }

    // Merkezi Çıkış (Single Logout)
    if (req.method === 'POST' && pathname === '/api/sso/logout') {
        const sess = getValidSession(req);
        if (sess && sess.sid) {
            db.activeSessions = db.activeSessions.filter(s => s.sessionId !== sess.sid);
            addAuditLog('AUTH', sess.username, sess.sub, 'SINGLE_SIGN_OUT', 'Merkezi SSO oturumu kapatıldı.', true, clientIp);
        }
        return sendJson(
            res,
            200,
            { ok: true },
            {
                'Set-Cookie': [
                    'sso_session=; Path=/; Max-Age=0',
                    'sso_2fa_pending=; Path=/; Max-Age=0',
                    'staj_jwt=; Path=/; Max-Age=0',
                    'staj_local_session=; Path=/; Max-Age=0'
                ]
            }
        );
    }

    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        const htmlPath = path.join(__dirname, 'index.html');
        if (fs.existsSync(htmlPath)) {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            return fs.createReadStream(htmlPath).pipe(res);
        }
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('index.html bulunamadi.');
    }

    sendJson(res, 404, { hata: 'Uç nokta bulunamadı.' });
});

ssoServer.listen(PORT, () => {
    console.log(`Selçuk Üniversitesi Merkezi SSO aktif -> http://localhost:${PORT} (Test API: ${UNIV_API_BASE})`);
});