# =====================================================================
#  Sistem Lelang Barang Antik & Seni - Web Flask (satu file)
#  Jalankan: python app.py  lalu buka http://127.0.0.1:5000
# =====================================================================
import os
import uuid
from contextlib import contextmanager
from decimal import Decimal, InvalidOperation
from functools import wraps

import pymysql
from flask import Flask, flash, redirect, render_template, request, session
from jinja2 import DictLoader
from werkzeug.security import check_password_hash, generate_password_hash

# ----------------------------- KONFIGURASI ---------------------------------
DB_CONFIG = {
    "host": "localhost",
    "port": 3306,
    "user": "root",
    "password": "",          # isi kalau MySQL kamu pakai password
    "database": "lelang_barangantik_dan_seni",
}
SECRET_KEY = "ganti-dengan-kunci-rahasia-kamu"

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024   # foto maksimal 5 MB

# Foto barang disimpan di folder static/uploads (dibuat otomatis)
UPLOAD_DIR = os.path.join(app.root_path, "static", "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)
EKSTENSI_FOTO = {"jpg", "jpeg", "png", "webp", "gif"}


# ----------------------------- KONEKSI DATABASE ----------------------------
def get_conn():
    return pymysql.connect(**DB_CONFIG, cursorclass=pymysql.cursors.DictCursor)


@contextmanager
def transaction():
    """Beberapa query sekaligus: semua berhasil (commit) atau dibatalkan (rollback)."""
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            yield cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def query(sql, params=(), one=False):
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
        return (rows[0] if rows else None) if one else rows
    finally:
        conn.close()


def execute(sql, params=()):
    with transaction() as cur:
        cur.execute(sql, params)
        return cur.lastrowid


# ----------------------------- BANTUAN -------------------------------------
def rupiah(nilai):
    return "Rp " + f"{float(nilai or 0):,.0f}".replace(",", ".")


def angka(teks):
    try:
        nilai = Decimal(str(teks).replace(".", "").replace(",", "").strip())
        return nilai if nilai > 0 else None
    except InvalidOperation:
        return None


app.jinja_env.filters["rupiah"] = rupiah


def simpan_foto(berkas):
    """Menyimpan foto upload ke static/uploads dan mengembalikan nama filenya."""
    if not berkas or not berkas.filename:
        return None
    ekstensi = berkas.filename.rsplit(".", 1)[-1].lower()
    if ekstensi not in EKSTENSI_FOTO:
        return None
    nama = uuid.uuid4().hex + "." + ekstensi
    berkas.save(os.path.join(UPLOAD_DIR, nama))
    return nama


def hapus_foto(nama):
    if nama and os.path.exists(os.path.join(UPLOAD_DIR, nama)):
        os.remove(os.path.join(UPLOAD_DIR, nama))

IKON = {"lukisan": "🖼️", "keramik": "🏺", "patung": "🗿", "perhiasan": "💍", "uang": "🪙", "barang_antik": "🕰️"}
app.jinja_env.filters["ikon"] = lambda kategori: IKON.get((kategori or "").strip().lower(), "🏛️")

MENU = {
    "admin": [("/", "Beranda"), ("/admin/sesi", "Kelola Sesi"), ("/admin/pembayaran", "Pembayaran"),
              ("/admin/laporan", "Laporan"), ("/admin/data/user", "Data Master")],
    "peserta": [("/", "Beranda"), ("/kemenangan", "Kemenangan Saya"), ("/riwayat-bid", "Riwayat Penawaran"),
                ("/profil", "Profil Saya")],
    "penjual": [("/", "Beranda"), ("/barang-saya", "Barang Saya")],
    "kurator": [("/", "Beranda"), ("/kurasi", "Barang Kurasi")],
}
PROFIL = {"peserta": ("peserta_lelang", "id_peserta"),
          "penjual": ("penjual", "id_penjual"),
          "kurator": ("kurator", "id_kurator")}
TABEL = ["user", "penjual", "kurator", "peserta_lelang", "kategori_barang", "barang_lelang",
         "sesi_lelang", "penawaran_bid", "pemenang_lelang", "pembayaran"]


@app.context_processor
def isi_menu():
    return {"menu": MENU.get(session.get("role"), [])}


def login_required(*roles):
    def deco(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if "id_user" not in session:
                flash("Silakan masuk terlebih dahulu.", "gagal")
                return redirect("/login")
            if roles and session["role"] not in roles:
                flash("Halaman itu tidak tersedia untuk akun " + session["role"] + ".", "gagal")
                return redirect("/")
            return f(*args, **kwargs)
        return wrapper
    return deco


@app.errorhandler(pymysql.err.IntegrityError)
@app.errorhandler(pymysql.err.DataError)
def integrity_error(e):
    flash("Data ditolak database: " + str(e.args[1]), "gagal")
    return redirect(request.referrer or "/")


# ============================ LOGIN & DAFTAR ================================
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = query("SELECT * FROM user WHERE username = %s", (request.form["username"],), one=True)
        diketik = request.form["password"]
        if not user or user["status_user"] != "aktif":
            flash("Username tidak ditemukan atau akun nonaktif.", "gagal")
            return redirect("/login")
        if user["password"].startswith(("scrypt:", "pbkdf2:")):
            cocok = check_password_hash(user["password"], diketik)
        else:  # password lama masih teks biasa -> di-hash setelah login berhasil
            cocok = user["password"] == diketik
            if cocok:
                execute("UPDATE user SET password = %s WHERE id_user = %s",
                        (generate_password_hash(diketik), user["id_user"]))
        if not cocok:
            flash("Password salah.", "gagal")
            return redirect("/login")

        session.clear()
        session.update(id_user=user["id_user"], username=user["username"], role=user["role"])
        if user["role"] in PROFIL:  # simpan id_peserta / id_penjual / id_kurator
            tabel, kolom = PROFIL[user["role"]]
            profil = query(f"SELECT {kolom} FROM {tabel} WHERE id_user = %s", (user["id_user"],), one=True)
            session["id_profil"] = profil[kolom] if profil else None
        flash("Selamat datang, " + user["username"] + "!", "sukses")
        return redirect("/")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        with transaction() as cur:
            cur.execute("INSERT INTO user (username, password, email, role) VALUES (%s, %s, %s, 'peserta')",
                        (f["username"], generate_password_hash(f["password"]), f["email"]))
            cur.execute("""INSERT INTO peserta_lelang (id_user, nama_peserta, no_telp, alamat)
                           VALUES (%s, %s, %s, %s)""", (cur.lastrowid, f["nama"], f["no_telp"], f["alamat"]))
        flash("Pendaftaran berhasil. Silakan masuk.", "sukses")
        return redirect("/login")
    return render_template("register.html")


@app.get("/logout")
def logout():
    session.clear()
    flash("Kamu sudah keluar.", "sukses")
    return redirect("/login")


# ============================ BERANDA & DETAIL ==============================
SQL_BARANG = """
    SELECT b.*, k.nama_kategori, pj.nama_penjual, kr.nama_kurator,
           s.id_sesi, s.status_sesi, s.tanggal_mulai, s.tanggal_selesai,
           (SELECT MAX(jumlah_penawaran) FROM penawaran_bid WHERE id_sesi = s.id_sesi) AS bid_tertinggi,
           (SELECT COUNT(*) FROM penawaran_bid WHERE id_sesi = s.id_sesi) AS jumlah_bid
    FROM barang_lelang b
    JOIN kategori_barang k ON k.id_kategori = b.id_kategori
    JOIN penjual pj        ON pj.id_penjual = b.id_penjual
    JOIN kurator kr        ON kr.id_kurator = b.id_kurator
    LEFT JOIN sesi_lelang s ON s.id_sesi = (SELECT MAX(id_sesi) FROM sesi_lelang WHERE id_barang = b.id_barang)
"""


@app.get("/")
def beranda():
    """Halaman utama: bisa dilihat siapa saja, termasuk yang belum login."""
    barang = query(SQL_BARANG + " ORDER BY (s.status_sesi = 'berlangsung') DESC, b.id_barang DESC")
    stat = query("""SELECT (SELECT COUNT(*) FROM barang_lelang) AS barang,
                           (SELECT COUNT(*) FROM sesi_lelang WHERE status_sesi = 'berlangsung') AS berlangsung,
                           (SELECT COUNT(*) FROM peserta_lelang) AS peserta,
                           (SELECT COUNT(*) FROM kategori_barang) AS kategori""", one=True)
    return render_template("beranda.html", barang=barang, stat=stat)


@app.get("/barang/<int:id_barang>")
def detail_barang(id_barang):
    b = query(SQL_BARANG + " WHERE b.id_barang = %s", (id_barang,), one=True)
    if not b:
        flash("Barang tidak ditemukan.", "gagal")
        return redirect("/")
    riwayat = query("""SELECT p.nama_peserta, pb.jumlah_penawaran, pb.waktu_bid
                       FROM penawaran_bid pb JOIN peserta_lelang p ON p.id_peserta = pb.id_peserta
                       WHERE pb.id_sesi = %s ORDER BY pb.jumlah_penawaran DESC""", (b["id_sesi"],))
    minimal = (b["bid_tertinggi"] or b["harga_awal"]) + 100000
    return render_template("detail.html", b=b, riwayat=riwayat, minimal=minimal)


@app.post("/barang/<int:id_barang>/bid")
@login_required("peserta")
def ajukan_bid(id_barang):
    b = query(SQL_BARANG + " WHERE b.id_barang = %s", (id_barang,), one=True)
    jumlah = angka(request.form.get("jumlah"))
    batas = b["bid_tertinggi"] or b["harga_awal"]
    if b["status_sesi"] != "berlangsung":
        flash("Lelang untuk barang ini sedang tidak berlangsung.", "gagal")
    elif not session.get("id_profil"):
        flash("Akun ini belum terdaftar sebagai peserta lelang.", "gagal")
    elif not jumlah or jumlah <= batas:
        flash("Penawaran harus lebih tinggi dari " + rupiah(batas) + ".", "gagal")
    else:
        execute("INSERT INTO penawaran_bid (id_peserta, id_sesi, jumlah_penawaran) VALUES (%s, %s, %s)",
                (session["id_profil"], b["id_sesi"], jumlah))
        flash("Penawaran " + rupiah(jumlah) + " berhasil diajukan!", "sukses")
    return redirect(f"/barang/{id_barang}")


@app.post("/barang/<int:id_barang>/foto")
@login_required("penjual", "admin")
def ganti_foto(id_barang):
    """Penjual (pemilik barang) atau admin mengganti foto barang."""
    b = query("SELECT id_penjual, foto FROM barang_lelang WHERE id_barang = %s", (id_barang,), one=True)
    if not b or (session["role"] == "penjual" and b["id_penjual"] != session.get("id_profil")):
        flash("Kamu tidak bisa mengubah foto barang ini.", "gagal")
        return redirect("/")
    foto = simpan_foto(request.files.get("foto"))
    if not foto:
        flash("Pilih file foto berformat JPG, PNG, WEBP, atau GIF.", "gagal")
    else:
        execute("UPDATE barang_lelang SET foto = %s WHERE id_barang = %s", (foto, id_barang))
        hapus_foto(b["foto"])   # foto lama dihapus dari folder
        flash("Foto barang berhasil diganti.", "sukses")
    return redirect(f"/barang/{id_barang}")


@app.errorhandler(413)
def foto_terlalu_besar(e):
    flash("Ukuran foto terlalu besar (maksimal 5 MB).", "gagal")
    return redirect(request.referrer or "/")


# ============================ PESERTA: MENANG & BAYAR =======================
@app.get("/kemenangan")
@login_required("peserta")
def kemenangan():
    data = query("""SELECT pm.id_pemenang, pm.harga_menang, pm.tanggal_menang, b.nama_barang,
                           pb.id_pembayaran, pb.metode_pembayaran, pb.status_pembayaran
                    FROM pemenang_lelang pm
                    JOIN sesi_lelang s   ON s.id_sesi = pm.id_sesi
                    JOIN barang_lelang b ON b.id_barang = s.id_barang
                    LEFT JOIN pembayaran pb ON pb.id_pemenang = pm.id_pemenang
                    WHERE pm.id_peserta = %s ORDER BY pm.tanggal_menang DESC""", (session.get("id_profil"),))
    return render_template("kemenangan.html", data=data)


@app.post("/bayar/<int:id_pemenang>")
@login_required("peserta")
def bayar(id_pemenang):
    menang = query("SELECT * FROM pemenang_lelang WHERE id_pemenang = %s AND id_peserta = %s",
                   (id_pemenang, session.get("id_profil")), one=True)
    metode = request.form.get("metode")
    if not menang or metode not in ("transfer_bank", "tunai", "e_wallet", "kartu_kredit"):
        flash("Data pembayaran tidak valid.", "gagal")
        return redirect("/kemenangan")
    ada = query("SELECT * FROM pembayaran WHERE id_pemenang = %s", (id_pemenang,), one=True)
    if ada and ada["status_pembayaran"] != "gagal":
        flash("Pembayaran untuk barang ini sudah tercatat.", "gagal")
    elif ada:  # pembayaran sebelumnya gagal -> boleh bayar ulang
        execute("""UPDATE pembayaran SET metode_pembayaran = %s, status_pembayaran = 'menunggu',
                   tanggal_pembayaran = NOW() WHERE id_pemenang = %s""", (metode, id_pemenang))
        flash("Pembayaran ulang dikirim, menunggu verifikasi admin.", "sukses")
    else:
        execute("""INSERT INTO pembayaran (id_pemenang, tanggal_pembayaran, jumlah_pembayaran, metode_pembayaran)
                   VALUES (%s, NOW(), %s, %s)""", (id_pemenang, menang["harga_menang"], metode))
        flash("Pembayaran dikirim, menunggu verifikasi admin.", "sukses")
    return redirect("/kemenangan")


# ============================ PESERTA: INVOICE, PROFIL, RIWAYAT ============
@app.get("/invoice/<int:id_pembayaran>")
@login_required("peserta", "admin")
def invoice(id_pembayaran):
    inv = query("""SELECT pb.*, pm.id_peserta, pm.tanggal_menang, pm.harga_menang, s.id_sesi,
                          b.nama_barang, b.deskripsi, b.tahun_pembuatan, k.nama_kategori, pj.nama_penjual,
                          ps.nama_peserta, ps.no_telp, ps.alamat, u.email
                   FROM pembayaran pb
                   JOIN pemenang_lelang pm ON pm.id_pemenang = pb.id_pemenang
                   JOIN sesi_lelang s      ON s.id_sesi = pm.id_sesi
                   JOIN barang_lelang b    ON b.id_barang = s.id_barang
                   JOIN kategori_barang k  ON k.id_kategori = b.id_kategori
                   JOIN penjual pj         ON pj.id_penjual = b.id_penjual
                   JOIN peserta_lelang ps  ON ps.id_peserta = pm.id_peserta
                   JOIN user u             ON u.id_user = ps.id_user
                   WHERE pb.id_pembayaran = %s""", (id_pembayaran,), one=True)
    if not inv or (session["role"] == "peserta" and inv["id_peserta"] != session.get("id_profil")):
        flash("Invoice tidak ditemukan.", "gagal")
        return redirect("/")
    tanggal = inv["tanggal_pembayaran"] or inv["tanggal_menang"]
    nomor = f"INV-{tanggal:%Y%m%d}-{inv['id_pembayaran']:04d}"
    return render_template("invoice.html", inv=inv, nomor=nomor)


@app.route("/profil", methods=["GET", "POST"])
@login_required("peserta")
def profil():
    if request.method == "POST":
        f = request.form
        with transaction() as cur:
            cur.execute("UPDATE peserta_lelang SET nama_peserta = %s, no_telp = %s, alamat = %s WHERE id_peserta = %s",
                        (f["nama_peserta"], f["no_telp"], f["alamat"], session["id_profil"]))
            cur.execute("UPDATE user SET email = %s WHERE id_user = %s", (f["email"], session["id_user"]))
            if f.get("password_baru"):
                cur.execute("UPDATE user SET password = %s WHERE id_user = %s",
                            (generate_password_hash(f["password_baru"]), session["id_user"]))
        flash("Profil berhasil diperbarui.", "sukses")
        return redirect("/profil")
    data = query("""SELECT p.*, u.username, u.email FROM peserta_lelang p JOIN user u ON u.id_user = p.id_user
                    WHERE p.id_peserta = %s""", (session.get("id_profil"),), one=True)
    return render_template("profil.html", p=data)


@app.get("/riwayat-bid")
@login_required("peserta")
def riwayat_bid():
    data = query("""SELECT pb.id_bid, pb.waktu_bid, pb.jumlah_penawaran, b.id_barang, b.nama_barang, s.status_sesi,
                           (SELECT MAX(jumlah_penawaran) FROM penawaran_bid WHERE id_sesi = pb.id_sesi) AS tertinggi,
                           EXISTS(SELECT 1 FROM pemenang_lelang WHERE id_bid = pb.id_bid) AS menang
                    FROM penawaran_bid pb
                    JOIN sesi_lelang s   ON s.id_sesi = pb.id_sesi
                    JOIN barang_lelang b ON b.id_barang = s.id_barang
                    WHERE pb.id_peserta = %s ORDER BY pb.waktu_bid DESC""", (session.get("id_profil"),))
    return render_template("riwayat_bid.html", data=data)


@app.post("/bid/<int:id_bid>/batal")
@login_required("peserta")
def batal_bid(id_bid):
    bid = query("""SELECT pb.id_bid, s.status_sesi,
                          EXISTS(SELECT 1 FROM pemenang_lelang WHERE id_bid = pb.id_bid) AS menang
                   FROM penawaran_bid pb JOIN sesi_lelang s ON s.id_sesi = pb.id_sesi
                   WHERE pb.id_bid = %s AND pb.id_peserta = %s""", (id_bid, session.get("id_profil")), one=True)
    if not bid:
        flash("Penawaran tidak ditemukan.", "gagal")
    elif bid["status_sesi"] != "berlangsung" or bid["menang"]:
        flash("Penawaran hanya bisa dibatalkan saat sesi masih berlangsung.", "gagal")
    else:
        execute("DELETE FROM penawaran_bid WHERE id_bid = %s", (id_bid,))
        flash("Penawaran berhasil dibatalkan.", "sukses")
    return redirect("/riwayat-bid")


# ============================ PENJUAL: BARANG SAYA ==========================
@app.route("/barang-saya", methods=["GET", "POST"])
@login_required("penjual")
def barang_saya():
    if request.method == "POST":
        f = request.form
        harga = angka(f.get("harga_awal"))
        if not harga:
            flash("Harga awal harus berupa angka.", "gagal")
        else:
            foto = simpan_foto(request.files.get("foto"))
            execute("""INSERT INTO barang_lelang (id_penjual, id_kurator, id_kategori, nama_barang, deskripsi,
                                                  foto, tahun_pembuatan, harga_awal)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                    (session["id_profil"], f["id_kurator"], f["id_kategori"], f["nama_barang"],
                     f["deskripsi"], foto, f["tahun_pembuatan"] or None, harga))
            flash("Barang " + f["nama_barang"] + " berhasil ditambahkan.", "sukses")
        return redirect("/barang-saya")
    barang = query(SQL_BARANG + " WHERE b.id_penjual = %s ORDER BY b.id_barang DESC", (session.get("id_profil"),))
    return render_template("barang_saya.html", barang=barang,
                           kategori=query("SELECT * FROM kategori_barang"),
                           kurator=query("SELECT * FROM kurator"))


# ============================ KURATOR =======================================
@app.get("/kurasi")
@login_required("kurator")
def kurasi():
    barang = query(SQL_BARANG + " WHERE b.id_kurator = %s ORDER BY b.id_barang DESC", (session.get("id_profil"),))
    return render_template("kurasi.html", barang=barang)


# ============================ ADMIN =========================================
@app.get("/admin/sesi")
@login_required("admin")
def admin_sesi():
    sesi = query("""SELECT s.*, b.nama_barang,
                           (SELECT MAX(jumlah_penawaran) FROM penawaran_bid WHERE id_sesi = s.id_sesi) AS bid_tertinggi
                    FROM sesi_lelang s JOIN barang_lelang b ON b.id_barang = s.id_barang
                    ORDER BY s.id_sesi DESC""")
    siap = query("""SELECT id_barang, nama_barang FROM barang_lelang b WHERE status_barang = 'tersedia'
                    AND NOT EXISTS (SELECT 1 FROM sesi_lelang s WHERE s.id_barang = b.id_barang
                                    AND s.status_sesi IN ('terjadwal', 'berlangsung'))""")
    return render_template("admin_sesi.html", sesi=sesi, siap=siap)


@app.post("/admin/sesi/baru")
@login_required("admin")
def sesi_baru():
    f = request.form
    execute("INSERT INTO sesi_lelang (id_barang, tanggal_mulai, tanggal_selesai) VALUES (%s, %s, %s)",
            (f["id_barang"], f["tanggal_mulai"].replace("T", " "), f["tanggal_selesai"].replace("T", " ")))
    flash("Sesi lelang baru berhasil dijadwalkan.", "sukses")
    return redirect("/admin/sesi")


@app.post("/admin/sesi/<int:id_sesi>/mulai")
@login_required("admin")
def mulai_sesi(id_sesi):
    with transaction() as cur:
        cur.execute("UPDATE sesi_lelang SET status_sesi = 'berlangsung' WHERE id_sesi = %s", (id_sesi,))
        cur.execute("""UPDATE barang_lelang SET status_barang = 'dilelang'
                       WHERE id_barang = (SELECT id_barang FROM sesi_lelang WHERE id_sesi = %s)""", (id_sesi,))
    flash("Sesi dimulai. Peserta sekarang bisa menawar.", "sukses")
    return redirect("/admin/sesi")


@app.post("/admin/sesi/<int:id_sesi>/tutup")
@login_required("admin")
def tutup_sesi(id_sesi):
    """Bid tertinggi otomatis jadi pemenang; status sesi & barang ikut diperbarui."""
    with transaction() as cur:
        cur.execute("SELECT id_barang FROM sesi_lelang WHERE id_sesi = %s", (id_sesi,))
        id_barang = cur.fetchone()["id_barang"]
        cur.execute("""SELECT id_bid, id_peserta, jumlah_penawaran FROM penawaran_bid WHERE id_sesi = %s
                       ORDER BY jumlah_penawaran DESC, waktu_bid ASC LIMIT 1""", (id_sesi,))
        bid = cur.fetchone()
        cur.execute("SELECT id_pemenang FROM pemenang_lelang WHERE id_sesi = %s", (id_sesi,))
        sudah_ada = cur.fetchone()
        cur.execute("UPDATE sesi_lelang SET status_sesi = 'selesai' WHERE id_sesi = %s", (id_sesi,))
        if not bid:
            cur.execute("UPDATE barang_lelang SET status_barang = 'tersedia' WHERE id_barang = %s", (id_barang,))
            pesan = "Sesi ditutup tanpa penawaran. Barang kembali tersedia."
        else:
            if not sudah_ada:
                cur.execute("""INSERT INTO pemenang_lelang (id_sesi, id_peserta, id_bid, tanggal_menang, harga_menang)
                               VALUES (%s, %s, %s, CURDATE(), %s)""",
                            (id_sesi, bid["id_peserta"], bid["id_bid"], bid["jumlah_penawaran"]))
            cur.execute("UPDATE barang_lelang SET status_barang = 'terjual' WHERE id_barang = %s", (id_barang,))
            pesan = "Sesi ditutup. Pemenang: penawaran " + rupiah(bid["jumlah_penawaran"]) + "."
    flash(pesan, "sukses")
    return redirect("/admin/sesi")


@app.get("/admin/pembayaran")
@login_required("admin")
def admin_pembayaran():
    data = query("""SELECT pb.*, ps.nama_peserta, b.nama_barang
                    FROM pembayaran pb
                    JOIN pemenang_lelang pm ON pm.id_pemenang = pb.id_pemenang
                    JOIN peserta_lelang ps  ON ps.id_peserta = pm.id_peserta
                    JOIN sesi_lelang s      ON s.id_sesi = pm.id_sesi
                    JOIN barang_lelang b    ON b.id_barang = s.id_barang
                    ORDER BY pb.status_pembayaran = 'menunggu' DESC, pb.tanggal_pembayaran DESC""")
    return render_template("admin_pembayaran.html", data=data)


@app.post("/admin/pembayaran/<int:id_pembayaran>/<status>")
@login_required("admin")
def verifikasi_pembayaran(id_pembayaran, status):
    if status in ("berhasil", "gagal"):
        execute("UPDATE pembayaran SET status_pembayaran = %s WHERE id_pembayaran = %s", (status, id_pembayaran))
        flash("Status pembayaran diubah menjadi " + status + ".", "sukses")
    return redirect("/admin/pembayaran")


@app.get("/admin/laporan")
@login_required("admin")
def admin_laporan():
    hasil = query("""
        SELECT b.nama_barang, k.nama_kategori, pj.nama_penjual, ps.nama_peserta AS pemenang,
               b.harga_awal, pm.harga_menang, pm.tanggal_menang,
               COALESCE(pb.status_pembayaran, 'belum bayar') AS status_pembayaran
        FROM pemenang_lelang pm
        JOIN sesi_lelang s      ON s.id_sesi = pm.id_sesi
        JOIN barang_lelang b    ON b.id_barang = s.id_barang
        JOIN kategori_barang k  ON k.id_kategori = b.id_kategori
        JOIN penjual pj         ON pj.id_penjual = b.id_penjual
        JOIN peserta_lelang ps  ON ps.id_peserta = pm.id_peserta
        LEFT JOIN pembayaran pb ON pb.id_pemenang = pm.id_pemenang
        ORDER BY pm.tanggal_menang""")
    kategori = query("""
        SELECT k.nama_kategori, COUNT(pm.id_pemenang) AS terjual,
               COALESCE(SUM(pm.harga_menang), 0) AS total, COALESCE(AVG(pm.harga_menang), 0) AS rata
        FROM kategori_barang k
        LEFT JOIN barang_lelang b    ON b.id_kategori = k.id_kategori
        LEFT JOIN sesi_lelang s      ON s.id_barang = b.id_barang
        LEFT JOIN pemenang_lelang pm ON pm.id_sesi = s.id_sesi
        GROUP BY k.id_kategori, k.nama_kategori ORDER BY total DESC""")
    return render_template("admin_laporan.html", hasil=hasil, kategori=kategori)


@app.get("/admin/data/<tabel>")
@login_required("admin")
def admin_data(tabel):
    if tabel not in TABEL:
        return redirect("/admin/data/user")
    rows = query(f"SELECT * FROM `{tabel}`")
    for r in rows:
        r.pop("password", None)  # password tidak ditampilkan
    return render_template("admin_data.html", rows=rows, tabel=tabel, daftar=TABEL)


# ============================ TAMPILAN (HTML) ===============================
TEMPLATES = {
"base.html": """<!DOCTYPE html>
<html lang="id"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lelang Barang Antik & Seni</title>
<style>
*{box-sizing:border-box;margin:0}
body{font-family:"Segoe UI",Arial,sans-serif;background:#f4efe9;color:#2b1d14;font-size:15px}
header{background:#2b1d14;padding:14px 32px;display:flex;align-items:center;gap:24px;flex-wrap:wrap}
.brand{font-family:Georgia,serif;font-size:21px;color:#c9a227;text-decoration:none;font-weight:bold}
nav{display:flex;align-items:center;gap:6px;flex:1;flex-wrap:wrap}
nav a{color:#e8d9c4;text-decoration:none;padding:8px 14px;border-radius:8px}
nav a:hover{background:#5c4033}
nav a.aktif{background:#8b5a2b;color:#fff}
.pengguna{margin-left:auto;color:#c9b79f;font-size:13px;margin-right:8px}
main{max-width:1150px;margin:0 auto;padding:28px 24px}
h1{font-family:Georgia,serif;font-size:30px;margin-bottom:6px}
h2{font-family:Georgia,serif;font-size:21px;margin:26px 0 12px}
.sub{color:#7a6a5c;margin-bottom:22px}
.flash{padding:12px 16px;border-radius:10px;margin-bottom:18px}
.flash.sukses{background:#dfeee4;color:#1e5b34}
.flash.gagal{background:#f6dcdc;color:#8a2323}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:18px}
.kartu{background:#fff;border-radius:14px;padding:20px;box-shadow:0 1px 3px rgba(0,0,0,.06);display:flex;flex-direction:column;gap:8px}
.kartu h3{font-family:Georgia,serif;font-size:18px}
.kartu .harga{font-size:20px;font-weight:bold;color:#8b5a2b}
.kecil{font-size:13px;color:#7a6a5c}
.badge{display:inline-block;padding:3px 10px;border-radius:20px;font-size:12px;background:#eee3d6;color:#5c4033;width:fit-content}
.b-berlangsung,.b-berhasil,.b-tersedia{background:#dfeee4;color:#1e5b34}
.b-menunggu,.b-terjadwal,.b-dilelang{background:#f6ecc9;color:#7a5a06}
.b-gagal,.b-dibatalkan{background:#f6dcdc;color:#8a2323}
.btn{display:inline-block;background:#8b5a2b;color:#fff;border:0;padding:9px 16px;border-radius:8px;cursor:pointer;
     text-decoration:none;font-size:14px;font-family:inherit}
.btn:hover{background:#6e4520}
.btn.emas{background:#c9a227;color:#2b1d14}
.btn.merah{background:#a33b3b}
.btn.hijau{background:#3e6259}
.panel{background:#fff;border-radius:14px;padding:22px;box-shadow:0 1px 3px rgba(0,0,0,.06)}
.dua{display:grid;grid-template-columns:3fr 2fr;gap:22px}
@media(max-width:800px){.dua{grid-template-columns:1fr}}
form.isi{display:grid;gap:12px}
label{font-size:13px;font-weight:600;color:#5c4033}
input,select,textarea{width:100%;padding:10px 12px;border:1px solid #d9cbb8;border-radius:8px;font:inherit;background:#fff}
.tabel{background:#fff;border-radius:14px;overflow-x:auto;box-shadow:0 1px 3px rgba(0,0,0,.06)}
table{width:100%;border-collapse:collapse;font-size:14px}
th{background:#8b5a2b;color:#fff;text-align:left;padding:11px 14px;white-space:nowrap}
td{padding:10px 14px;border-bottom:1px solid #eee3d6;vertical-align:middle}
tr:nth-child(even) td{background:#faf7f3}
.aksi{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.aksi select{width:auto;padding:7px}
.login{max-width:420px;margin:50px auto}
.gambar{height:150px;border-radius:10px;background:linear-gradient(135deg,#efe3d0,#d9c4a3);display:flex;
        align-items:center;justify-content:center;font-size:64px;margin-bottom:4px}
.gambar.besar{height:300px;font-size:120px;margin-bottom:16px}
.gambar img{width:100%;height:100%;object-fit:cover;border-radius:10px}
.hero{background:linear-gradient(135deg,#2b1d14,#5c4033);color:#f4efe9;border-radius:18px;padding:44px 40px;margin-bottom:30px}
.hero h1{font-size:38px;color:#fff;max-width:640px}
.hero p{color:#e0cfb6;max-width:600px;margin:10px 0 22px;font-size:16px}
.hero .angka{display:flex;gap:36px;margin-top:28px;flex-wrap:wrap}
.hero .angka b{display:block;font-family:Georgia,serif;font-size:30px;color:#c9a227}
.hero .angka span{font-size:13px;color:#e0cfb6}
@media print{header,.no-print,.flash{display:none!important}body{background:#fff}main{padding:0}.panel{box-shadow:none}}
.tab{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:16px}
.tab a{padding:7px 12px;border-radius:8px;background:#fff;color:#5c4033;text-decoration:none;font-size:13px}
.tab a.aktif{background:#8b5a2b;color:#fff}
</style></head><body>
<header>
  <a class="brand" href="/">Lelang Antik &amp; Seni</a>
  <nav>
  {% if session.role %}
    {% for url, label in menu %}<a href="{{ url }}" class="{{ 'aktif' if request.path == url }}">{{ label }}</a>{% endfor %}
    <span class="pengguna">{{ session.username }} &middot; {{ session.role }}</span>
    <a href="/logout" class="btn">Keluar</a>
  {% else %}
    <a href="/" class="{{ 'aktif' if request.path == '/' }}">Beranda</a>
    <a href="/login" style="margin-left:auto">Masuk</a><a href="/register" class="btn emas">Daftar</a>
  {% endif %}
  </nav>
</header>
<main>
  {% for kategori, pesan in get_flashed_messages(with_categories=true) %}<div class="flash {{ kategori }}">{{ pesan }}</div>{% endfor %}
  {% block isi %}{% endblock %}
</main></body></html>""",

"login.html": """{% extends 'base.html' %}{% block isi %}
<div class="panel login">
  <h1>Masuk</h1><p class="sub">Sistem Lelang Barang Antik &amp; Seni</p>
  <form method="post" class="isi">
    <div><label>Username</label><input name="username" required autofocus></div>
    <div><label>Password</label><input type="password" name="password" required></div>
    <button class="btn">Masuk</button>
    <p class="kecil">Belum punya akun peserta? <a href="/register">Daftar di sini</a></p>
  </form>
</div>{% endblock %}""",

"register.html": """{% extends 'base.html' %}{% block isi %}
<div class="panel login">
  <h1>Daftar Peserta</h1><p class="sub">Buat akun untuk ikut menawar barang lelang.</p>
  <form method="post" class="isi">
    <div><label>Nama lengkap</label><input name="nama" required></div>
    <div><label>Username</label><input name="username" required></div>
    <div><label>Email</label><input type="email" name="email" required></div>
    <div><label>Password</label><input type="password" name="password" required minlength="6"></div>
    <div><label>No. telepon</label><input name="no_telp" required maxlength="15"></div>
    <div><label>Alamat</label><input name="alamat"></div>
    <button class="btn">Daftar</button>
  </form>
</div>{% endblock %}""",

"kartu_barang.html": """<div class="kartu">
  <div class="gambar">{% if b.foto %}<img src="/static/uploads/{{ b.foto }}" alt="{{ b.nama_barang }}">{% else %}{{ b.nama_kategori|ikon }}{% endif %}</div>
  <span class="badge b-{{ b.status_sesi or b.status_barang }}">{{ 'Lelang ' ~ b.status_sesi if b.status_sesi else b.status_barang }}</span>
  <h3>{{ b.nama_barang }}</h3>
  <span class="kecil">{{ b.nama_kategori|title }} &middot; Tahun {{ b.tahun_pembuatan or '-' }}</span>
  <span class="kecil">{{ 'Penawaran tertinggi' if b.bid_tertinggi else 'Harga awal' }}</span>
  <span class="harga">{{ (b.bid_tertinggi or b.harga_awal)|rupiah }}</span>
  <span class="kecil">{{ b.jumlah_bid or 0 }} penawaran</span>
  <a class="btn" href="/barang/{{ b.id_barang }}">Lihat detail</a>
</div>""",

"beranda.html": """{% extends 'base.html' %}{% block isi %}
<section class="hero">
  <h1>Temukan barang antik &amp; karya seni bernilai sejarah</h1>
  <p>Setiap barang sudah dinilai oleh kurator ahli. Ikuti sesi lelang, ajukan penawaran terbaik, dan bawa pulang koleksi impianmu.</p>
  {% if not session.role %}<a href="/register" class="btn emas">Daftar sebagai peserta</a> <a href="/login" class="btn">Masuk</a>
  {% else %}<a href="#koleksi" class="btn emas">Lihat koleksi</a>{% endif %}
  <div class="angka">
    <div><b>{{ stat.barang }}</b><span>Barang koleksi</span></div>
    <div><b>{{ stat.berlangsung }}</b><span>Lelang berlangsung</span></div>
    <div><b>{{ stat.peserta }}</b><span>Peserta terdaftar</span></div>
    <div><b>{{ stat.kategori }}</b><span>Kategori</span></div>
  </div>
</section>
<h2 id="koleksi">Koleksi Lelang</h2>
<p class="sub">Barang dengan lelang berlangsung tampil paling atas dan bisa langsung ditawar.</p>
<div class="grid">{% for b in barang %}{% include 'kartu_barang.html' %}{% else %}<p>Belum ada barang.</p>{% endfor %}</div>
{% endblock %}""",

"detail.html": """{% extends 'base.html' %}{% block isi %}
<p class="kecil"><a href="/">&larr; Kembali ke koleksi</a></p>
<div class="dua" style="margin-top:14px">
  <div class="panel">
    <div class="gambar besar">{% if b.foto %}<img src="/static/uploads/{{ b.foto }}" alt="{{ b.nama_barang }}">{% else %}{{ b.nama_kategori|ikon }}{% endif %}</div>
    {% if session.role == 'admin' or (session.role == 'penjual' and session.id_profil == b.id_penjual) %}
      <form method="post" action="/barang/{{ b.id_barang }}/foto" enctype="multipart/form-data" class="aksi" style="margin-bottom:16px">
        <input type="file" name="foto" accept="image/*" required style="flex:1">
        <button class="btn">{{ 'Ganti foto' if b.foto else 'Upload foto' }}</button>
      </form>
    {% endif %}
    <span class="badge b-{{ b.status_sesi or b.status_barang }}">{{ 'Lelang ' ~ b.status_sesi if b.status_sesi else b.status_barang }}</span>
    <h1 style="margin-top:10px">{{ b.nama_barang }}</h1>
    <p class="sub">{{ b.deskripsi or '' }}</p>
    <table>
      <tr><td>Kategori</td><td>{{ b.nama_kategori|title }}</td></tr>
      <tr><td>Tahun pembuatan</td><td>{{ b.tahun_pembuatan or '-' }}</td></tr>
      <tr><td>Penjual</td><td>{{ b.nama_penjual }}</td></tr>
      <tr><td>Dikurasi oleh</td><td>{{ b.nama_kurator }}</td></tr>
      <tr><td>Harga awal</td><td>{{ b.harga_awal|rupiah }}</td></tr>
      {% if b.id_sesi %}<tr><td>Jadwal sesi</td><td>{{ b.tanggal_mulai }} s/d {{ b.tanggal_selesai }}</td></tr>{% endif %}
    </table>
  </div>
  <div class="panel">
    <span class="kecil">{{ 'Penawaran tertinggi' if b.bid_tertinggi else 'Harga awal' }}</span>
    <div class="harga" style="font-size:28px;font-weight:bold;color:#8b5a2b;margin-bottom:14px">{{ (b.bid_tertinggi or b.harga_awal)|rupiah }}</div>
    {% if session.role == 'peserta' and b.status_sesi == 'berlangsung' %}
      <form method="post" action="/barang/{{ b.id_barang }}/bid" class="isi">
        <div><label>Jumlah penawaran (Rp)</label><input name="jumlah" type="number" min="{{ minimal|int }}" step="1000" value="{{ minimal|int }}" required></div>
        <button class="btn emas">Ajukan Penawaran</button>
      </form>
    {% elif b.status_sesi != 'berlangsung' %}
      <p class="kecil">Penawaran hanya bisa diajukan saat sesi lelang berlangsung.</p>
    {% else %}
      <p class="kecil">{% if not session.role %}<a href="/login">Masuk</a> atau <a href="/register">daftar</a> sebagai peserta untuk menawar.{% else %}Hanya akun peserta yang bisa menawar.{% endif %}</p>
    {% endif %}
    <h2>Riwayat penawaran</h2>
    {% for r in riwayat %}
      <p style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid #eee3d6">
        <span>{{ r.nama_peserta }}<br><span class="kecil">{{ r.waktu_bid }}</span></span><b>{{ r.jumlah_penawaran|rupiah }}</b></p>
    {% else %}<p class="kecil">Belum ada penawaran.</p>{% endfor %}
  </div>
</div>{% endblock %}""",

"kemenangan.html": """{% extends 'base.html' %}{% block isi %}
<h1>Kemenangan Saya</h1><p class="sub">Barang yang kamu menangkan dan status pembayarannya.</p>
<div class="tabel"><table>
<tr><th>Barang</th><th>Tanggal menang</th><th>Harga menang</th><th>Pembayaran</th><th>Aksi</th></tr>
{% for d in data %}<tr>
  <td>{{ d.nama_barang }}</td><td>{{ d.tanggal_menang }}</td><td>{{ d.harga_menang|rupiah }}</td>
  <td>{% if d.status_pembayaran %}<span class="badge b-{{ d.status_pembayaran }}">{{ d.status_pembayaran }}</span>
      <span class="kecil">{{ d.metode_pembayaran|replace('_', ' ') }}</span>{% else %}<span class="badge">belum bayar</span>{% endif %}</td>
  <td>{% if not d.status_pembayaran or d.status_pembayaran == 'gagal' %}
    <form method="post" action="/bayar/{{ d.id_pemenang }}" class="aksi">
      <select name="metode"><option value="transfer_bank">Transfer bank</option><option value="e_wallet">E-wallet</option>
      <option value="kartu_kredit">Kartu kredit</option><option value="tunai">Tunai</option></select>
      <button class="btn emas">Checkout / Bayar</button></form>
  {% else %}<a class="btn" href="/invoice/{{ d.id_pembayaran }}">Lihat invoice</a>{% endif %}</td>
</tr>{% else %}<tr><td colspan="5">Kamu belum memenangkan lelang.</td></tr>{% endfor %}
</table></div>{% endblock %}""",

"barang_saya.html": """{% extends 'base.html' %}{% block isi %}
<h1>Barang Saya</h1><p class="sub">Daftarkan barang antik atau karya seni untuk dilelang.</p>
<div class="dua">
  <div class="grid">{% for b in barang %}{% include 'kartu_barang.html' %}{% else %}<p>Belum ada barang.</p>{% endfor %}</div>
  <div class="panel"><h2 style="margin-top:0">Tambah barang</h2>
    <form method="post" class="isi" enctype="multipart/form-data">
      <div><label>Nama barang</label><input name="nama_barang" required maxlength="150"></div>
      <div><label>Deskripsi</label><textarea name="deskripsi" rows="3"></textarea></div>
      <div><label>Foto barang (opsional, maks. 5 MB)</label><input type="file" name="foto" accept="image/*"></div>
      <div><label>Kategori</label><select name="id_kategori">{% for k in kategori %}<option value="{{ k.id_kategori }}">{{ k.nama_kategori|title }}</option>{% endfor %}</select></div>
      <div><label>Kurator</label><select name="id_kurator">{% for k in kurator %}<option value="{{ k.id_kurator }}">{{ k.nama_kurator }} ({{ k.spesialisasi }})</option>{% endfor %}</select></div>
      <div><label>Tahun pembuatan</label><input name="tahun_pembuatan" type="number" min="1901" max="2155"></div>
      <div><label>Harga awal (Rp)</label><input name="harga_awal" type="number" min="1000" step="1000" required></div>
      <button class="btn emas">Simpan barang</button>
    </form></div>
</div>{% endblock %}""",

"invoice.html": """{% extends 'base.html' %}{% block isi %}
<div class="no-print aksi" style="margin-bottom:16px">
  <a class="btn" href="{{ '/admin/pembayaran' if session.role == 'admin' else '/kemenangan' }}">&larr; Kembali</a>
  <button class="btn emas" onclick="window.print()">Cetak / Simpan PDF</button>
</div>
<div class="panel" style="max-width:820px;margin:0 auto;padding:40px">
  <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:16px;border-bottom:3px solid #c9a227;padding-bottom:18px">
    <div><h1 style="color:#8b5a2b">INVOICE</h1><p class="kecil">Lelang Barang Antik &amp; Seni</p></div>
    <div style="text-align:right"><b>{{ nomor }}</b><br><span class="kecil">Tanggal: {{ inv.tanggal_pembayaran or '-' }}</span><br>
      <span class="badge b-{{ inv.status_pembayaran }}" style="margin-top:6px">{{ inv.status_pembayaran|upper }}</span></div>
  </div>
  <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:16px;margin:22px 0">
    <div><span class="kecil">DITAGIHKAN KEPADA</span><br><b>{{ inv.nama_peserta }}</b><br>{{ inv.email }}<br>{{ inv.no_telp }}<br>{{ inv.alamat or '' }}</div>
    <div style="text-align:right"><span class="kecil">DETAIL LELANG</span><br>Sesi #{{ inv.id_sesi }}<br>Tanggal menang: {{ inv.tanggal_menang }}<br>Penjual: {{ inv.nama_penjual }}</div>
  </div>
  <table>
    <tr><th>Barang</th><th>Kategori</th><th>Tahun</th><th style="text-align:right">Harga menang</th></tr>
    <tr><td><b>{{ inv.nama_barang }}</b><br><span class="kecil">{{ inv.deskripsi or '' }}</span></td><td>{{ inv.nama_kategori|title }}</td>
        <td>{{ inv.tahun_pembuatan or '-' }}</td><td style="text-align:right">{{ inv.harga_menang|rupiah }}</td></tr>
    <tr><td colspan="3" style="text-align:right"><b>Total dibayar</b></td>
        <td style="text-align:right;font-size:18px;color:#8b5a2b"><b>{{ inv.jumlah_pembayaran|rupiah }}</b></td></tr>
  </table>
  <p style="margin-top:20px">Metode pembayaran: <b>{{ inv.metode_pembayaran|replace('_', ' ')|title }}</b></p>
  <p class="kecil" style="margin-top:28px">Invoice ini dibuat otomatis oleh sistem. Status pembayaran diverifikasi oleh admin lelang.</p>
</div>{% endblock %}""",

"profil.html": """{% extends 'base.html' %}{% block isi %}
<h1>Profil Saya</h1><p class="sub">Ubah data diri dan password akunmu.</p>
<div class="panel" style="max-width:560px">
  <form method="post" class="isi">
    <div><label>Username</label><input value="{{ p.username }}" disabled></div>
    <div><label>Nama lengkap</label><input name="nama_peserta" value="{{ p.nama_peserta }}" required maxlength="100"></div>
    <div><label>Email</label><input type="email" name="email" value="{{ p.email }}" required></div>
    <div><label>No. telepon</label><input name="no_telp" value="{{ p.no_telp }}" required maxlength="15"></div>
    <div><label>Alamat</label><textarea name="alamat" rows="2">{{ p.alamat or '' }}</textarea></div>
    <div><label>Password baru (kosongkan jika tidak diganti)</label><input type="password" name="password_baru" minlength="6"></div>
    <p class="kecil">Terdaftar sejak {{ p.tanggal_daftar }}</p>
    <button class="btn emas">Simpan perubahan</button>
  </form>
</div>{% endblock %}""",

"riwayat_bid.html": """{% extends 'base.html' %}{% block isi %}
<h1>Riwayat Penawaran</h1><p class="sub">Semua penawaran yang pernah kamu ajukan. Penawaran bisa dibatalkan selama sesi masih berlangsung.</p>
<div class="tabel"><table>
<tr><th>Barang</th><th>Waktu</th><th>Penawaranmu</th><th>Tertinggi saat ini</th><th>Sesi</th><th>Posisi</th><th>Aksi</th></tr>
{% for d in data %}<tr>
  <td><a href="/barang/{{ d.id_barang }}">{{ d.nama_barang }}</a></td><td class="kecil">{{ d.waktu_bid }}</td>
  <td>{{ d.jumlah_penawaran|rupiah }}</td><td>{{ d.tertinggi|rupiah }}</td>
  <td><span class="badge b-{{ d.status_sesi }}">{{ d.status_sesi }}</span></td>
  <td>{% if d.menang %}<span class="badge b-berhasil">Menang</span>{% elif d.jumlah_penawaran == d.tertinggi %}<span class="badge b-berlangsung">Tertinggi</span>{% else %}<span class="badge b-gagal">Terlewati</span>{% endif %}</td>
  <td>{% if d.status_sesi == 'berlangsung' and not d.menang %}
    <form method="post" action="/bid/{{ d.id_bid }}/batal" onsubmit="return confirm('Batalkan penawaran ini?')"><button class="btn merah">Batalkan</button></form>
  {% else %}-{% endif %}</td>
</tr>{% else %}<tr><td colspan="7">Kamu belum pernah mengajukan penawaran.</td></tr>{% endfor %}
</table></div>{% endblock %}""",

"kurasi.html": """{% extends 'base.html' %}{% block isi %}
<h1>Barang Kurasi</h1><p class="sub">Barang yang ditugaskan kepadamu untuk dinilai.</p>
<div class="grid">{% for b in barang %}{% include 'kartu_barang.html' %}{% else %}<p>Belum ada barang yang ditugaskan.</p>{% endfor %}</div>
{% endblock %}""",

"admin_sesi.html": """{% extends 'base.html' %}{% block isi %}
<h1>Kelola Sesi Lelang</h1><p class="sub">Jadwalkan, mulai, dan tutup sesi. Saat ditutup, penawar tertinggi otomatis jadi pemenang.</p>
<div class="panel" style="margin-bottom:22px"><h2 style="margin-top:0">Jadwalkan sesi baru</h2>
{% if siap %}<form method="post" action="/admin/sesi/baru" class="aksi" style="align-items:end">
  <div style="flex:2"><label>Barang (status tersedia)</label><select name="id_barang" style="width:100%">{% for b in siap %}<option value="{{ b.id_barang }}">{{ b.nama_barang }}</option>{% endfor %}</select></div>
  <div style="flex:1"><label>Mulai</label><input type="datetime-local" name="tanggal_mulai" required></div>
  <div style="flex:1"><label>Selesai</label><input type="datetime-local" name="tanggal_selesai" required></div>
  <button class="btn emas">Jadwalkan</button></form>
{% else %}<p class="kecil">Tidak ada barang berstatus tersedia. Penjual perlu menambah barang terlebih dahulu.</p>{% endif %}
</div>
<div class="tabel"><table>
<tr><th>ID</th><th>Barang</th><th>Jadwal</th><th>Penawaran tertinggi</th><th>Status</th><th>Aksi</th></tr>
{% for s in sesi %}<tr>
  <td>{{ s.id_sesi }}</td><td>{{ s.nama_barang }}</td><td class="kecil">{{ s.tanggal_mulai }}<br>{{ s.tanggal_selesai }}</td>
  <td>{{ s.bid_tertinggi|rupiah if s.bid_tertinggi else '-' }}</td>
  <td><span class="badge b-{{ s.status_sesi }}">{{ s.status_sesi }}</span></td>
  <td class="aksi">
    {% if s.status_sesi == 'terjadwal' %}<form method="post" action="/admin/sesi/{{ s.id_sesi }}/mulai"><button class="btn hijau">Mulai</button></form>{% endif %}
    {% if s.status_sesi == 'berlangsung' %}<form method="post" action="/admin/sesi/{{ s.id_sesi }}/tutup"><button class="btn merah">Tutup &amp; tentukan pemenang</button></form>{% endif %}
  </td></tr>{% endfor %}
</table></div>{% endblock %}""",

"admin_pembayaran.html": """{% extends 'base.html' %}{% block isi %}
<h1>Verifikasi Pembayaran</h1><p class="sub">Konfirmasi pembayaran dari pemenang lelang.</p>
<div class="tabel"><table>
<tr><th>ID</th><th>Pemenang</th><th>Barang</th><th>Jumlah</th><th>Metode</th><th>Tanggal</th><th>Status</th><th>Aksi</th></tr>
{% for d in data %}<tr>
  <td>{{ d.id_pembayaran }}</td><td>{{ d.nama_peserta }}</td><td>{{ d.nama_barang }}</td><td>{{ d.jumlah_pembayaran|rupiah }}</td>
  <td>{{ d.metode_pembayaran|replace('_', ' ') }}</td><td class="kecil">{{ d.tanggal_pembayaran }}</td>
  <td><span class="badge b-{{ d.status_pembayaran }}">{{ d.status_pembayaran }}</span></td>
  <td class="aksi">{% if d.status_pembayaran == 'menunggu' %}
    <form method="post" action="/admin/pembayaran/{{ d.id_pembayaran }}/berhasil"><button class="btn hijau">Terima</button></form>
    <form method="post" action="/admin/pembayaran/{{ d.id_pembayaran }}/gagal"><button class="btn merah">Tolak</button></form>
  {% endif %}<a class="btn emas" href="/invoice/{{ d.id_pembayaran }}">Invoice</a></td></tr>{% else %}<tr><td colspan="8">Belum ada pembayaran.</td></tr>{% endfor %}
</table></div>{% endblock %}""",

"admin_laporan.html": """{% extends 'base.html' %}{% block isi %}
<h1>Laporan Lelang</h1><p class="sub">Dihasilkan dengan JOIN 6 tabel, GROUP BY, SUM, dan AVG.</p>
<h2>Hasil lelang</h2>
<div class="tabel"><table>
<tr><th>Barang</th><th>Kategori</th><th>Penjual</th><th>Pemenang</th><th>Harga awal</th><th>Harga menang</th><th>Tanggal</th><th>Pembayaran</th></tr>
{% for h in hasil %}<tr><td>{{ h.nama_barang }}</td><td>{{ h.nama_kategori|title }}</td><td>{{ h.nama_penjual }}</td><td>{{ h.pemenang }}</td>
<td>{{ h.harga_awal|rupiah }}</td><td>{{ h.harga_menang|rupiah }}</td><td>{{ h.tanggal_menang }}</td>
<td><span class="badge b-{{ h.status_pembayaran }}">{{ h.status_pembayaran }}</span></td></tr>{% endfor %}
</table></div>
<h2>Penjualan per kategori</h2>
<div class="tabel"><table>
<tr><th>Kategori</th><th>Barang terjual</th><th>Total penjualan</th><th>Rata-rata</th></tr>
{% for k in kategori %}<tr><td>{{ k.nama_kategori|title }}</td><td>{{ k.terjual }}</td><td>{{ k.total|rupiah }}</td><td>{{ k.rata|rupiah }}</td></tr>{% endfor %}
</table></div>{% endblock %}""",

"admin_data.html": """{% extends 'base.html' %}{% block isi %}
<h1>Data Master</h1><p class="sub">Isi setiap tabel di database {{ config_db }}.</p>
<div class="tab">{% for t in daftar %}<a href="/admin/data/{{ t }}" class="{{ 'aktif' if t == tabel }}">{{ t }}</a>{% endfor %}</div>
<div class="tabel"><table>
{% if rows %}<tr>{% for k in rows[0].keys() %}<th>{{ k }}</th>{% endfor %}</tr>
{% for r in rows %}<tr>{% for v in r.values() %}<td>{{ v if v is not none else '-' }}</td>{% endfor %}</tr>{% endfor %}
{% else %}<tr><td>Tabel kosong.</td></tr>{% endif %}
</table></div>{% endblock %}""",
}
app.jinja_loader = DictLoader(TEMPLATES)


@app.context_processor
def info_db():
    return {"config_db": DB_CONFIG["database"]}


if __name__ == "__main__":
    app.run(debug=True)