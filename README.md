# SunoDown Desktop (macOS Intel – Big Sur+)

نسخة تطبيق macOS من مشروع SunoDown (https://github.com/hanjaegyeong/suno-downloader).

- الواجهة (React + Vite) والـ server (Express + curl) كيخدمو داخل التطبيق على `127.0.0.1` فقط.
- كيحمل **playlists عمومية** ديال Suno: MP3 (WAV إلا ربطتي جلسة Pro ديالك). الأغاني الفردية والـ playlists الخاصة ماكتدعمهاش.
- التحميلات كتتحفظ فـ `~/Downloads/SunoDown` (File ← Open Downloads Folder).
- تم حذف Google Analytics وإعلانات AdSense من النسخة المكتبية.

## البناء (GitHub Actions)
1. ارفع كل محتوى هاد المجلد (مع `.github`) لمستودع GitHub.
2. Actions ← **Build macOS DMG** ← **Run workflow**.
3. نزل `SunoDown-DMG` من Artifacts.

## أول تشغيل
التطبيق غير موقّع: كليك يمين ← **Open** ← **Open**.

## ملاحظة
مشروع SunoDown الأصلي ما فيه ملف LICENSE، فاستعملو للاستعمال الشخصي. احترم شروط خدمة Suno.
