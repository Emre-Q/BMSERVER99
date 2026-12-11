/**
 * ============================================================================
 * T.C. SELÇUK ÜNİVERSİTESİ TEKNOLOJİ FAKÜLTESİ
 * STAJ OTOMASYONU ALT SİSTEMİ (stajOtomasyonu.js)
 *
 * Hibrit Kimlik Doğrulama (Canva Modeli):
 *   1. Tek Şifre (SSO) ile RS256 JWT üzerinden şifresiz hızlı geçiş
 *   2. Yerel E-posta/Şifre ile giriş, harici (üniversite dışı) kayıt ve şifre değiştirme
 *   3. Aynı e-posta adresine sahip hesapların otomatik tek kayıtta birleştirilmesi
 * ============================================================================
 */

const http = require('http');
const crypto = require('crypto');

function escapeHtml(str) {
    return String(str || '').replace(/[&<>"']/g, (m) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[m]));
}

function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
    return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
    if (!stored || !stored.includes(':')) return false;
    const [salt, origHash] = stored.split(':');
    const derived = crypto.scryptSync(String(password), salt, 64);
    const origBuf = Buffer.from(origHash, 'hex');
    if (derived.length !== origBuf.length) return false;
    return crypto.timingSafeEqual(derived, origBuf);
}

// Yerel oturumlar için süreç içi imzalama anahtarı
const LOCAL_SESSION_SECRET = crypto.randomBytes(32);

function signLocalSession(payload) {
    const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = crypto.createHmac('sha256', LOCAL_SESSION_SECRET).update(data).digest('base64url');
    return `${data}.${sig}`;
}

function verifyLocalSession(token) {
    try {
        const parts = String(token || '').split('.');
        if (parts.length !== 2) return null;
        const [data, sig] = parts;
        const expected = crypto.createHmac('sha256', LOCAL_SESSION_SECRET).update(data).digest('base64url');
        if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
        const payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
        if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) return null;
        return payload;
    } catch {
        return null;
    }
}

function ensureStajLocalAccounts(db) {
    if (!db.stajDb) db.stajDb = { applications: [], notebooks: [], localAccounts: [] };
    if (!Array.isArray(db.stajDb.localAccounts)) {
        db.stajDb.localAccounts = [
            {
                id: 'SU-OGR-202633001',
                email: '202633001@ogr.selcuk.edu.tr',
                adSoyad: 'Erkan Yavuz',
                role: 'BM Stajyer Öğrenci',
                bolumKodu: 'BM',
                ogrenciNo: '202633001',
                passwordHash: hashPassword('StajYerel2026!'),
                isExternal: false,
                ssoLinked: true,
                ssoSub: 'SU-OGR-202633001',
                createdAt: '04.12.2026 09:00'
            },
            {
                id: 'EXT-ASELSAN-01',
                email: 'ik@aselsankonya.com.tr',
                adSoyad: 'Murat Demir (ASELSAN Konya)',
                role: 'Dış Firma Yetkilisi',
                bolumKodu: 'DIS',
                ogrenciNo: 'HARICI',
                passwordHash: hashPassword('Aselsan2026!'),
                isExternal: true,
                ssoLinked: false,
                ssoSub: null,
                createdAt: '04.12.2026 09:15'
            }
        ];
    }
    return db.stajDb.localAccounts;
}

function createStajHandler(deps) {
    const {
        getDb,
        saveDatabase,
        verifyRs256Jwt,
        addAuditLog,
        getClientIp,
        parseJsonBody,
        parseCookies,
        sendJson,
        nowStamp,
        onSingleLogout
    } = deps;

    return async function handleStajRequest(req, res, isEmbedded = true) {
        const db = getDb();
        const localAccounts = ensureStajLocalAccounts(db);
        const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
        const pathname = isEmbedded ? (parsedUrl.pathname.replace(/^\/staj-app/, '') || '/') : parsedUrl.pathname;
        const basePath = isEmbedded ? '/staj-app' : '';
        const ssoOrigin = isEmbedded ? '' : (process.env.SSO_BASE_URL || 'http://localhost:4000');
        const returnTarget = encodeURIComponent(isEmbedded ? '/staj-app/callback' : `http://localhost:${process.env.STAJ_PORT || 4002}/callback`);
        const ssoRedirectUrl = `${ssoOrigin}/?redirect_uri=${returnTarget}&app_code=staj-otomasyonu&app_name=${encodeURIComponent('Staj Otomasyonu')}`;

        if (req.method === 'GET' && pathname === '/api/sistem-durumu') {
            const stajApp = db.applications.find(a => a.code === 'staj-otomasyonu');
            return sendJson(res, 200, {
                uygulama: 'staj-otomasyonu',
                durum: stajApp ? stajApp.status : 'Aktif',
                hibritGiris: true,
                zaman: nowStamp()
            });
        }

        // 1) SSO Callback: RS256 JWT doğrular ve e-posta üzerinden yerel hesapla birleştirir
        if (pathname === '/callback' || parsedUrl.searchParams.has('token')) {
            const incomingToken = parsedUrl.searchParams.get('token');
            const verified = await verifyRs256Jwt(incomingToken);
            if (verified && verified.aud === 'staj-otomasyonu') {
                const emailLower = String(verified.email || '').trim().toLowerCase();
                let linked = localAccounts.find(a => a.email.toLowerCase() === emailLower);
                if (linked) {
                    const wasLinked = linked.ssoLinked;
                    linked.ssoLinked = true;
                    linked.ssoSub = verified.sub;
                    if (!wasLinked) {
                        addAuditLog('STAJ', verified.name, verified.sub, 'ACCOUNT_LINKED', `${emailLower} yerel hesabı Tek Şifre (SSO) ile birleştirildi.`, true, getClientIp(req));
                    }
                } else if (emailLower) {
                    linked = {
                        id: verified.sub,
                        email: emailLower,
                        adSoyad: verified.name,
                        role: verified.app_role || 'BM Stajyer Öğrenci',
                        bolumKodu: verified.bolum_kodu || 'BM',
                        ogrenciNo: verified.ogrenci_no || '-',
                        passwordHash: null,
                        isExternal: false,
                        ssoLinked: true,
                        ssoSub: verified.sub,
                        createdAt: nowStamp().slice(0, 16)
                    };
                    localAccounts.push(linked);
                }
                saveDatabase(db);

                res.writeHead(302, {
                    'Set-Cookie': [
                        `staj_jwt=${incomingToken}; Path=/; HttpOnly; SameSite=Lax`,
                        'staj_local_session=; Path=/; Max-Age=0'
                    ],
                    Location: basePath || '/'
                });
                return res.end();
            }
        }

        // 2) Yerel Giriş (Canva Modeli: hem harici kullanıcılar hem yerel şifreli üni kullanıcıları)
        if (req.method === 'POST' && pathname === '/api/local-login') {
            const body = await parseJsonBody(req);
            const emailLower = String(body.email || '').trim().toLowerCase();
            const password = String(body.password || '');
            const acc = localAccounts.find(a => a.email.toLowerCase() === emailLower);

            if (!acc || !acc.passwordHash || !verifyPassword(password, acc.passwordHash)) {
                return sendJson(res, 401, {
                    ok: false,
                    hata: acc && !acc.passwordHash
                        ? 'Bu hesap Tek Şifre (SSO) ile oluşturulmuş; yerel şifre tanımlanmamış. "Tek Şifre ile Giriş" butonunu kullanabilirsiniz.'
                        : 'E-posta veya yerel parola hatalı.'
                });
            }

            const localToken = signLocalSession({
                sub: acc.ssoSub || acc.id,
                local_id: acc.id,
                name: acc.adSoyad,
                email: acc.email,
                app_role: acc.role,
                bolum_kodu: acc.bolumKodu,
                ogrenci_no: acc.ogrenciNo,
                is_external: Boolean(acc.isExternal),
                sso_linked: Boolean(acc.ssoLinked),
                auth_mode: 'local',
                exp: Math.floor(Date.now() / 1000) + 3600 * 8
            });

            addAuditLog('STAJ', acc.email, acc.ssoSub || acc.id, 'LOCAL_LOGIN_OK', `Staj Otomasyonu yerel giriş (${acc.isExternal ? 'Üniversite Dışı' : 'Hesap Birleşik'}).`, true, getClientIp(req));
            return sendJson(
                res,
                200,
                { ok: true },
                {
                    'Set-Cookie': [
                        `staj_local_session=${localToken}; Path=/; HttpOnly; SameSite=Lax`,
                        'staj_jwt=; Path=/; Max-Age=0'
                    ]
                }
            );
        }

        // 3) Harici (Üniversite Dışı) Kullanıcı Kaydı
        if (req.method === 'POST' && pathname === '/api/local-register') {
            const body = await parseJsonBody(req);
            const emailLower = String(body.email || '').trim().toLowerCase();
            const adSoyad = String(body.adSoyad || '').trim();
            const password = String(body.password || '');
            const kurum = String(body.kurum || 'Kurum Dışı').trim();

            if (!emailLower.includes('@') || !adSoyad || password.length < 4) {
                return sendJson(res, 400, { ok: false, hata: 'Geçerli bir e-posta, ad soyad ve en az 4 karakterli parola giriniz.' });
            }
            if (localAccounts.some(a => a.email.toLowerCase() === emailLower)) {
                return sendJson(res, 409, { ok: false, hata: 'Bu e-posta adresi ile zaten kayıt mevcut. Lütfen giriş yapın.' });
            }

            const isUniMail = emailLower.endsWith('@selcuk.edu.tr') || emailLower.endsWith('@ogr.selcuk.edu.tr');
            if (isUniMail) {
                return sendJson(res, 400, { ok: false, hata: 'Üniversite e-postaları için kayıt gerekmez; doğrudan "Tek Şifre (SSO) ile Giriş" yapabilirsiniz.' });
            }

            const newAcc = {
                id: `EXT-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
                email: emailLower,
                adSoyad: `${adSoyad} (${kurum})`,
                role: 'Dış Firma Yetkilisi',
                bolumKodu: 'DIS',
                ogrenciNo: 'HARICI',
                passwordHash: hashPassword(password),
                isExternal: true,
                ssoLinked: false,
                ssoSub: null,
                createdAt: nowStamp().slice(0, 16)
            };
            localAccounts.push(newAcc);
            addAuditLog('STAJ', newAcc.email, newAcc.id, 'EXTERNAL_REGISTER', `Üniversite dışı harici kayıt oluşturuldu (${kurum}).`, true, getClientIp(req));

            const localToken = signLocalSession({
                sub: newAcc.id,
                local_id: newAcc.id,
                name: newAcc.adSoyad,
                email: newAcc.email,
                app_role: newAcc.role,
                bolum_kodu: newAcc.bolumKodu,
                ogrenci_no: newAcc.ogrenciNo,
                is_external: true,
                sso_linked: false,
                auth_mode: 'local',
                exp: Math.floor(Date.now() / 1000) + 3600 * 8
            });

            return sendJson(
                res,
                200,
                { ok: true },
                { 'Set-Cookie': `staj_local_session=${localToken}; Path=/; HttpOnly; SameSite=Lax` }
            );
        }

        // Aktif oturumu çöz (SSO JWT veya Yerel Oturum)
        const cookies = parseCookies(req);
        const ssoPayload = await verifyRs256Jwt(cookies.staj_jwt);
        const localPayload = !ssoPayload ? verifyLocalSession(cookies.staj_local_session) : null;
        const activeAuth = ssoPayload
            ? { ...ssoPayload, auth_mode: 'sso' }
            : localPayload;

        // 4) Çıkış (SSO ile girdiyse merkezi çıkış, yerel girdiyse sadece yerel çıkış)
        if (pathname === '/logout') {
            if (ssoPayload) {
                if (typeof onSingleLogout === 'function') onSingleLogout(req);
                res.writeHead(302, {
                    'Set-Cookie': [
                        'staj_jwt=; Path=/; Max-Age=0',
                        'staj_local_session=; Path=/; Max-Age=0',
                        'sso_session=; Path=/; Max-Age=0'
                    ],
                    Location: `${ssoOrigin}/?logged_out=1`
                });
                return res.end();
            }
            res.writeHead(302, {
                'Set-Cookie': 'staj_local_session=; Path=/; Max-Age=0',
                Location: basePath || '/'
            });
            return res.end();
        }

        const stajMeta = db.applications.find(a => a.code === 'staj-otomasyonu');
        if (stajMeta && stajMeta.status !== 'Aktif') {
            res.writeHead(503, { 'Content-Type': 'text/html; charset=utf-8' });
            return res.end(`<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><title>Staj Otomasyonu</title><script src="https://cdn.tailwindcss.com"></script></head><body class="bg-slate-100 min-h-screen flex items-center justify-center p-4"><div class="max-w-md w-full bg-white rounded-3xl p-8 shadow-lg border border-amber-200 text-center"><h1 class="text-xl font-extrabold text-slate-900 mb-2">Staj Otomasyonu (${escapeHtml(stajMeta.status)})</h1><p class="text-sm text-slate-600 mb-6">${escapeHtml(stajMeta.maintenanceMsg || 'Geçici olarak kapalı.')}</p><a href="${ssoOrigin}/" class="inline-block px-5 py-2.5 rounded-xl bg-slate-900 text-white text-xs font-bold">← SSO Portalına Dön</a></div></body></html>`);
        }

        // 5) Oturum yoksa zorla yönlendirmek yerine Hibrit Giriş Ekranı göster
        if (!activeAuth) {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            return res.end(`<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Selçuk Üniversitesi | Staj Otomasyonu Giriş</title>
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-100 text-slate-900 min-h-screen flex items-center justify-center p-4">
    <div class="max-w-4xl w-full grid grid-cols-1 md:grid-cols-12 bg-white rounded-3xl shadow-xl border border-slate-200 overflow-hidden">
        <div class="md:col-span-5 bg-[#0B2447] text-white p-7 flex flex-col justify-between">
            <div>
                <span class="inline-block px-3 py-1 rounded-full bg-white/10 text-amber-300 text-[11px] font-bold mb-4">ALT OTOMASYON • HİBRİT GİRİŞ</span>
                <h1 class="text-2xl font-extrabold mb-3">Staj Otomasyonu</h1>
                <p class="text-xs text-slate-300 leading-relaxed mb-5">
                    Üniversite mensupları <strong>Selçuk Tek Şifre (SSO)</strong> ile şifresiz geçebilir; üniversite dışı firma yetkilileri veya yerel hesap sahipleri kendi e-postalarıyla giriş yapıp şifrelerini yönetebilir.
                </p>
                <a href="${ssoRedirectUrl}" class="block w-full text-center py-3.5 px-4 rounded-2xl bg-amber-400 hover:bg-amber-300 text-slate-950 font-extrabold text-xs shadow-md transition">
                    Selçuk Tek Şifre (SSO) ile Giriş Yap →
                </a>
                <p class="text-[11px] text-slate-300 mt-3">
                    Aynı e-posta ile hem yerel hem Tek Şifre girişi yapıldığında hesaplar otomatik birleşir.
                </p>
            </div>
            <div class="pt-4 mt-6 border-t border-white/10 text-[11px] text-slate-300 flex justify-between">
                <span>RS256 + Yerel Oturum</span>
                <a href="${ssoOrigin}/" class="text-amber-300 hover:underline">SSO Ana Portal ↗</a>
            </div>
        </div>

        <div class="md:col-span-7 p-7 sm:p-8">
            <div class="flex gap-2 bg-slate-100 p-1 rounded-xl mb-5 text-xs font-bold">
                <button id="tabLogin" onclick="switchTab('login')" class="flex-1 py-2 rounded-lg bg-white text-[#0B2447] shadow-sm">Yerel Giriş</button>
                <button id="tabReg" onclick="switchTab('reg')" class="flex-1 py-2 rounded-lg text-slate-600">Harici Kayıt (Üni Dışı)</button>
            </div>

            <div id="errBox" class="hidden mb-4 p-3 rounded-xl bg-rose-50 border border-rose-200 text-xs font-bold text-rose-700"></div>

            <form id="loginForm" onsubmit="doLocalLogin(event)" class="space-y-3.5 text-xs">
                <div>
                    <label class="block font-bold text-slate-700 mb-1">E-Posta Adresi</label>
                    <input id="lEmail" type="email" required value="ik@aselsankonya.com.tr" class="w-full px-3.5 py-2.5 rounded-xl border border-slate-300" />
                </div>
                <div>
                    <label class="block font-bold text-slate-700 mb-1">Yerel Parola</label>
                    <input id="lPass" type="password" required value="Aselsan2026!" class="w-full px-3.5 py-2.5 rounded-xl border border-slate-300" />
                </div>
                <div class="flex flex-wrap gap-1.5">
                    <button type="button" onclick="fillLocal('ik@aselsankonya.com.tr','Aselsan2026!')" class="px-2.5 py-1 rounded-lg bg-slate-100 border border-slate-200 font-bold text-[11px]">ik@aselsankonya.com.tr (Üni Dışı)</button>
                    <button type="button" onclick="fillLocal('202633001@ogr.selcuk.edu.tr','StajYerel2026!')" class="px-2.5 py-1 rounded-lg bg-slate-100 border border-slate-200 font-bold text-[11px]">202633001@ogr (Yerel + SSO Birleşik)</button>
                </div>
                <button type="submit" class="w-full py-3 rounded-xl bg-[#0B2447] hover:bg-[#19376D] text-white font-bold">Yerel Hesap ile Giriş Yap</button>
            </form>

            <form id="regForm" onsubmit="doRegister(event)" class="hidden space-y-3 text-xs">
                <div>
                    <label class="block font-bold text-slate-700 mb-1">Ad Soyad</label>
                    <input id="rName" required placeholder="Örn: Zeynep Kaya" class="w-full px-3.5 py-2.5 rounded-xl border border-slate-300" />
                </div>
                <div>
                    <label class="block font-bold text-slate-700 mb-1">Kurum / Firma Adı</label>
                    <input id="rKurum" required placeholder="Örn: TUSAŞ / Dış Danışman" class="w-full px-3.5 py-2.5 rounded-xl border border-slate-300" />
                </div>
                <div>
                    <label class="block font-bold text-slate-700 mb-1">Kişisel / Kurum Dışı E-Posta</label>
                    <input id="rEmail" type="email" required placeholder="zeynep@firma.com" class="w-full px-3.5 py-2.5 rounded-xl border border-slate-300" />
                </div>
                <div>
                    <label class="block font-bold text-slate-700 mb-1">Parola (En az 4 karakter)</label>
                    <input id="rPass" type="password" required minlength="4" class="w-full px-3.5 py-2.5 rounded-xl border border-slate-300" />
                </div>
                <button type="submit" class="w-full py-3 rounded-xl bg-emerald-700 hover:bg-emerald-800 text-white font-bold">Harici Hesap Oluştur ve Gir</button>
            </form>
        </div>
    </div>
    <script>
        const BASE = '${basePath}';
        function switchTab(t) {
            document.getElementById('errBox').classList.add('hidden');
            document.getElementById('loginForm').classList.toggle('hidden', t !== 'login');
            document.getElementById('regForm').classList.toggle('hidden', t !== 'reg');
            document.getElementById('tabLogin').className = t === 'login' ? 'flex-1 py-2 rounded-lg bg-white text-[#0B2447] shadow-sm' : 'flex-1 py-2 rounded-lg text-slate-600';
            document.getElementById('tabReg').className = t === 'reg' ? 'flex-1 py-2 rounded-lg bg-white text-[#0B2447] shadow-sm' : 'flex-1 py-2 rounded-lg text-slate-600';
        }
        function fillLocal(e, p) {
            document.getElementById('lEmail').value = e;
            document.getElementById('lPass').value = p;
        }
        function showErr(msg) {
            const box = document.getElementById('errBox');
            box.textContent = msg;
            box.classList.remove('hidden');
        }
        async function doLocalLogin(e) {
            e.preventDefault();
            const res = await fetch(BASE + '/api/local-login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email: document.getElementById('lEmail').value, password: document.getElementById('lPass').value })
            });
            const data = await res.json();
            if (!res.ok || !data.ok) return showErr(data.hata || 'Giriş yapılamadı.');
            location.reload();
        }
        async function doRegister(e) {
            e.preventDefault();
            const res = await fetch(BASE + '/api/local-register', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    adSoyad: document.getElementById('rName').value,
                    kurum: document.getElementById('rKurum').value,
                    email: document.getElementById('rEmail').value,
                    password: document.getElementById('rPass').value
                })
            });
            const data = await res.json();
            if (!res.ok || !data.ok) return showErr(data.hata || 'Kayıt oluşturulamadı.');
            location.reload();
        }
    </script>
</body>
</html>`);
        }

        const linkedAccount = localAccounts.find(a => a.email.toLowerCase() === String(activeAuth.email || '').toLowerCase());
        const activeDept = activeAuth.bolum_kodu || 'BM';
        const localRole = activeAuth.app_role || 'Stajyer Öğrenci';
        const isCommission = localRole.includes('Komisyon') || localRole.includes('Başkan') || localRole.includes('Yönetici');
        const isExternalMentor = Boolean(activeAuth.is_external || linkedAccount?.isExternal);
        const isStudent = !isCommission && !isExternalMentor;

        if (req.method === 'POST') {
            const body = await parseJsonBody(req);

            // Alt otomasyon içi şifre değiştirme / yerel şifre tanımlama hakkı
            if (pathname === '/api/change-password') {
                if (!linkedAccount) {
                    return sendJson(res, 404, { ok: false, hata: 'Yerel hesap kaydı bulunamadı.' });
                }
                const newPass = String(body.newPassword || '');
                if (newPass.length < 4) {
                    return sendJson(res, 400, { ok: false, hata: 'Yeni parola en az 4 karakter olmalıdır.' });
                }
                if (linkedAccount.passwordHash && !verifyPassword(body.currentPassword, linkedAccount.passwordHash)) {
                    return sendJson(res, 400, { ok: false, hata: 'Mevcut yerel parolanız hatalı.' });
                }
                linkedAccount.passwordHash = hashPassword(newPass);
                addAuditLog('STAJ', linkedAccount.email, activeAuth.sub, 'LOCAL_PASSWORD_CHANGED', `${linkedAccount.email} yerel otomasyon şifresini güncelledi.`, true, getClientIp(req));
                return sendJson(res, 200, { ok: true, mesaj: 'Yerel şifreniz güncellendi. Artık bu şifreyle doğrudan giriş yapabilirsiniz.' });
            }

            if (pathname === '/api/basvuru' && isStudent) {
                const yeniId = `STJ-2026-${String(db.stajDb.applications.length + 1).padStart(3, '0')}`;
                db.stajDb.applications.unshift({
                    id: yeniId,
                    kullaniciId: activeAuth.sub,
                    ogrenciAdi: activeAuth.name,
                    ogrenciNo: activeAuth.ogrenci_no || '-',
                    bolumKodu: activeDept,
                    kurumAdi: String(body.kurumAdi || '').trim() || 'Belirtilmemiş Kurum',
                    stajTuru: String(body.stajTuru || 'Zorunlu Mühendislik Stajı (20 İş Günü)'),
                    baslangic: String(body.baslangic || '06.07.2026'),
                    bitis: String(body.bitis || '03.08.2026'),
                    durum: 'Komisyon İncelemesinde',
                    donemSonuNotu: 'Beklemede'
                });
                addAuditLog('STAJ', activeAuth.name, activeAuth.sub, 'STAJ_BASVURUSU', `${activeDept} için ${yeniId} başvurusu oluşturuldu.`, true, getClientIp(req));
                return sendJson(res, 200, { ok: true });
            }

            if (pathname === '/api/defter' && isStudent) {
                db.stajDb.notebooks.unshift({
                    id: `DEF-${Date.now()}`,
                    stajId: 'STJ-2026-001',
                    kullaniciId: activeAuth.sub,
                    ogrenciAdi: activeAuth.name,
                    bolumKodu: activeDept,
                    gunNo: Number(body.gunNo || 1),
                    tarih: String(body.tarih || '07.07.2026'),
                    konu: String(body.konu || '').trim() || 'Günlük staj çalışması',
                    durum: 'İnceleme Bekliyor'
                });
                saveDatabase(db);
                return sendJson(res, 200, { ok: true });
            }

            if (pathname === '/api/komisyon-karar' && (isCommission || isExternalMentor)) {
                const targetApp = db.stajDb.applications.find(a => a.id === body.id);
                if (targetApp) {
                    if (body.durum) targetApp.durum = body.durum;
                    if (body.donemSonuNotu) targetApp.donemSonuNotu = body.donemSonuNotu;
                    addAuditLog('STAJ', activeAuth.name, activeAuth.sub, isExternalMentor ? 'FIRMA_ONAYI' : 'KOMISYON_KARARI', `${targetApp.id} -> ${targetApp.durum}`, true, getClientIp(req));
                }
                return sendJson(res, 200, { ok: true });
            }
            return sendJson(res, 403, { hata: 'Bu işlem için yetkiniz yok.' });
        }

        const visibleApps = (isCommission || isExternalMentor)
            ? db.stajDb.applications
            : db.stajDb.applications.filter(a => a.kullaniciId === activeAuth.sub && a.bolumKodu === activeDept);

        const visibleNotebooks = (isCommission || isExternalMentor)
            ? db.stajDb.notebooks
            : db.stajDb.notebooks.filter(n => n.kullaniciId === activeAuth.sub && n.bolumKodu === activeDept);

        const hasLocalPassword = Boolean(linkedAccount?.passwordHash);
        const authBadge = activeAuth.auth_mode === 'sso'
            ? (linkedAccount?.passwordHash ? 'Tek Şifre (SSO) • Yerel Hesapla Birleşik' : 'Tek Şifre (SSO) Geçişi Aktif')
            : (isExternalMentor ? 'Yerel Oturum • Üniversite Dışı Kullanıcı' : 'Yerel Oturum • SSO ile Birleşik Kayıt');

        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Selçuk Üniversitesi | Staj Otomasyonu (${escapeHtml(activeDept)})</title>
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-50 text-slate-900 min-h-screen flex flex-col">
    <header class="bg-[#0B2447] text-white shadow-md">
        <div class="max-w-6xl mx-auto px-4 py-4 flex flex-wrap items-center justify-between gap-3">
            <div>
                <div class="text-[11px] uppercase tracking-wider text-amber-300 font-bold">Selçuk Üniversitesi Teknoloji Fakültesi • Hibrit Alt Otomasyon</div>
                <h1 class="text-lg sm:text-xl font-extrabold">Staj Otomasyonu Sistemi</h1>
            </div>
            <div class="flex flex-wrap items-center gap-2 text-xs">
                <span class="px-3 py-1.5 rounded-xl bg-white/10 font-mono">${escapeHtml(activeAuth.name)} • <strong>${escapeHtml(activeDept)}</strong> (${escapeHtml(localRole)})</span>
                ${!isExternalMentor ? `<a href="${ssoOrigin}/" class="px-3.5 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-extrabold transition">← SSO Portalına Dön</a>` : ''}
                <a href="${basePath}/logout" class="px-3.5 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white font-bold transition">Çıkış</a>
            </div>
        </div>
    </header>
    <main class="max-w-6xl w-full mx-auto px-4 py-7 space-y-6 flex-1">
        <div class="bg-white rounded-2xl border border-slate-200 p-4 flex flex-wrap items-center justify-between gap-2 text-xs shadow-sm">
            <div><strong class="text-[#0B2447]">Aktif Kimlik:</strong> <span class="font-mono text-slate-600">sub=${escapeHtml(activeAuth.sub)} | email=${escapeHtml(activeAuth.email)} | rol=${escapeHtml(localRole)}</span></div>
            <span class="px-2.5 py-1 rounded-full bg-emerald-100 text-emerald-800 font-bold">${escapeHtml(authBadge)}</span>
        </div>

        <div class="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm">
            <div class="flex flex-wrap items-center justify-between gap-2 mb-3">
                <div>
                    <h2 class="text-sm font-extrabold text-[#0B2447]">${hasLocalPassword ? 'Yerel Otomasyon Şifresini Değiştir' : 'İsteğe Bağlı Yerel Şifre Belirle'}</h2>
                    <p class="text-[11px] text-slate-500">Bu şifre yalnızca Staj Otomasyonu yerel girişi içindir; üniversite Tek Şifre parolanızı değiştirmez.</p>
                </div>
            </div>
            <form onsubmit="changePass(event)" class="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
                ${hasLocalPassword ? `<input id="currPass" type="password" required placeholder="Mevcut yerel şifreniz" class="px-3.5 py-2 rounded-xl border border-slate-300" />` : `<input id="currPass" type="hidden" value="" />`}
                <input id="newPass" type="password" required minlength="4" placeholder="Yeni yerel şifre (min 4 karakter)" class="px-3.5 py-2 rounded-xl border border-slate-300" />
                <button type="submit" class="px-4 py-2 rounded-xl bg-[#0B2447] hover:bg-[#19376D] text-white font-bold">${hasLocalPassword ? 'Şifreyi Güncelle' : 'Yerel Şifre Oluştur'}</button>
            </form>
            <div id="passMsg" class="mt-2 text-xs font-bold hidden"></div>
        </div>

        ${isStudent ? `
        <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div class="bg-white rounded-2xl border border-slate-200 p-6 shadow-sm">
                <h2 class="text-base font-extrabold text-[#0B2447] mb-3">Yeni Staj Başvurusu (${escapeHtml(activeDept)})</h2>
                <form onsubmit="submitBasvuru(event)" class="space-y-3 text-xs">
                    <input id="kurumAdi" required placeholder="Kurum Adı (Örn: ASELSAN Konya)" class="w-full px-3.5 py-2.5 rounded-xl border border-slate-300" />
                    <input id="stajTuru" value="Zorunlu Mühendislik Stajı (20 İş Günü)" class="w-full px-3.5 py-2.5 rounded-xl border border-slate-300" />
                    <div class="grid grid-cols-2 gap-2">
                        <input id="baslangic" value="06.07.2026" class="px-3.5 py-2 rounded-xl border border-slate-300 font-mono" />
                        <input id="bitis" value="03.08.2026" class="px-3.5 py-2 rounded-xl border border-slate-300 font-mono" />
                    </div>
                    <button type="submit" class="w-full py-2.5 rounded-xl bg-[#0B2447] text-white font-bold">Başvuruyu Gönder</button>
                </form>
            </div>
            <div class="bg-white rounded-2xl border border-slate-200 p-6 shadow-sm">
                <h2 class="text-base font-extrabold text-[#0B2447] mb-3">Günlük Staj Defteri</h2>
                <form onsubmit="submitDefter(event)" class="space-y-3 text-xs">
                    <div class="grid grid-cols-2 gap-2">
                        <input id="gunNo" type="number" min="1" value="${visibleNotebooks.length + 1}" class="px-3.5 py-2 rounded-xl border border-slate-300" />
                        <input id="tarih" value="07.07.2026" class="px-3.5 py-2 rounded-xl border border-slate-300 font-mono" />
                    </div>
                    <textarea id="konu" required rows="2" placeholder="Yapılan çalışma..." class="w-full px-3.5 py-2 rounded-xl border border-slate-300"></textarea>
                    <button type="submit" class="w-full py-2.5 rounded-xl bg-emerald-700 text-white font-bold">Defteri Kaydet</button>
                </form>
            </div>
        </div>` : ''}

        <div class="bg-white rounded-2xl border border-slate-200 p-6 shadow-sm">
            <h2 class="text-base font-extrabold text-[#0B2447] mb-4">${(isCommission || isExternalMentor) ? 'Komisyon & Firma Staj Başvuruları' : `Staj Başvurularım (${escapeHtml(activeDept)})`}</h2>
            <div class="space-y-3">
                ${visibleApps.length === 0 ? '<div class="text-xs text-slate-500">Bu profil için kayıtlı staj başvurusu bulunmuyor.</div>' : visibleApps.map(a => `
                    <div class="p-4 rounded-2xl border border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                        <div>
                            <div class="font-extrabold text-[#0B2447]">${escapeHtml(a.id)} • ${escapeHtml(a.ogrenciAdi)} [${escapeHtml(a.bolumKodu)}]</div>
                            <div class="text-slate-700">${escapeHtml(a.kurumAdi)} (${escapeHtml(a.baslangic)} - ${escapeHtml(a.bitis)})</div>
                        </div>
                        <div class="flex items-center gap-2">
                            <span class="px-3 py-1 rounded-full bg-sky-100 text-[#0B2447] font-bold">${escapeHtml(a.durum)}</span>
                            ${(isCommission || isExternalMentor) ? `
                                <button onclick="kararVer('${escapeHtml(a.id)}', '${isExternalMentor ? 'Firma Onayladı' : 'Onaylandı'}', 'Başarılı')" class="px-3 py-1.5 rounded-xl bg-emerald-600 text-white font-bold">${isExternalMentor ? 'Firma Onayı Ver' : 'Onayla'}</button>
                                <button onclick="kararVer('${escapeHtml(a.id)}', 'Reddedildi', 'Başarısız')" class="px-3 py-1.5 rounded-xl bg-rose-600 text-white font-bold">Reddet</button>
                            ` : ''}
                        </div>
                    </div>
                `).join('')}
            </div>
        </div>

        <div class="bg-white rounded-2xl border border-slate-200 p-6 shadow-sm">
            <h2 class="text-base font-extrabold text-[#0B2447] mb-3">Staj Defteri Kayıtları</h2>
            <div class="space-y-2 text-xs">
                ${visibleNotebooks.length === 0 ? '<div class="text-slate-500">Kayıt bulunmuyor.</div>' : visibleNotebooks.map(n => `<div class="p-3 rounded-xl bg-slate-50 border border-slate-200"><strong>Gün ${n.gunNo} (${escapeHtml(n.tarih)})</strong> • ${escapeHtml(n.ogrenciAdi)} [${escapeHtml(n.bolumKodu)}]: ${escapeHtml(n.konu)}</div>`).join('')}
            </div>
        </div>
    </main>
    <script>
        const BASE = '${basePath}';
        async function changePass(e) {
            e.preventDefault();
            const res = await fetch(BASE + '/api/change-password', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    currentPassword: document.getElementById('currPass').value,
                    newPassword: document.getElementById('newPass').value
                })
            });
            const data = await res.json();
            const el = document.getElementById('passMsg');
            el.classList.remove('hidden');
            el.className = data.ok ? 'mt-2 text-xs font-bold text-emerald-700' : 'mt-2 text-xs font-bold text-rose-700';
            el.textContent = data.mesaj || data.hata || 'İşlem tamamlandı.';
            if (data.ok) setTimeout(() => location.reload(), 900);
        }
        async function submitBasvuru(e) {
            e.preventDefault();
            await fetch(BASE + '/api/basvuru', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kurumAdi: document.getElementById('kurumAdi').value, stajTuru: document.getElementById('stajTuru').value, baslangic: document.getElementById('baslangic').value, bitis: document.getElementById('bitis').value }) });
            location.reload();
        }
        async function submitDefter(e) {
            e.preventDefault();
            await fetch(BASE + '/api/defter', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ gunNo: document.getElementById('gunNo').value, tarih: document.getElementById('tarih').value, konu: document.getElementById('konu').value }) });
            location.reload();
        }
        async function kararVer(id, durum, donemSonuNotu) {
            await fetch(BASE + '/api/komisyon-karar', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id, durum, donemSonuNotu }) });
            location.reload();
        }
    </script>
</body>
</html>`);
    };
}

module.exports = { createStajHandler };

if (require.main === module) {
    const PORT = Number(process.env.STAJ_PORT || 4002);
    const SSO_BASE_URL = process.env.SSO_BASE_URL || 'http://localhost:4000';
    let cachedPubKey = null;

    async function verifyWithSsoJwks(token) {
        try {
            const parts = String(token || '').split('.');
            if (parts.length !== 3) return null;
            if (!cachedPubKey) {
                const jwks = await (await fetch(`${SSO_BASE_URL}/.well-known/jwks.json`)).json();
                cachedPubKey = crypto.createPublicKey({ key: jwks.keys[0], format: 'jwk' });
            }
            const ok = crypto.verify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`), cachedPubKey, Buffer.from(parts[2], 'base64url'));
            if (!ok) return null;
            const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
            if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) return null;
            return payload;
        } catch {
            return null;
        }
    }

    const standaloneDb = {
        applications: [{ code: 'staj-otomasyonu', status: 'Aktif' }],
        stajDb: { applications: [], notebooks: [] }
    };

    const handler = createStajHandler({
        getDb: () => standaloneDb,
        saveDatabase: () => {},
        verifyRs256Jwt: verifyWithSsoJwks,
        addAuditLog: () => {},
        getClientIp: (r) => r.socket?.remoteAddress || '127.0.0.1',
        parseJsonBody: (req) => new Promise((res) => { let d = ''; req.on('data', c => d += c); req.on('end', () => { try { res(JSON.parse(d || '{}')); } catch { res({}); } }); }),
        parseCookies: (req) => { const o = {}; (req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > -1) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); }); return o; },
        sendJson: (res, s, o) => { res.writeHead(s, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(o)); },
        nowStamp: () => new Date().toLocaleString('tr-TR')
    });

    http.createServer((req, res) => handler(req, res, false))
        .listen(PORT, () => console.log(`Bağımsız Staj Otomasyonu aktif -> http://localhost:${PORT}`));
}