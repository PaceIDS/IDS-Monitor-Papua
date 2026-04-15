# monitor_log.py
import time
import smtplib
import ssl
import requests
import re
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
from fpdf import FPDF
import os # Buat cek file ada atau tidak

# --- KONFIGURASI EMAIL ---
# (Pastikan pakai App Password 16 digit dari Google)
SENDER_EMAIL = "ISI EMAIL PENGIRIM DISINI"
RECEIVER_EMAIL = "ISI EMAIL PENERIMA DISINI"
APP_PASSWORD =  "PASSWORD DARI APP GOOGLE ACCOUNT"

# --- VARIABEL KONTROL ---
fail_count = 0
MAX_FAILURES = 2 # Kirim email setiap 5 kali gagal
last_email_time = 0
COOLDOWN_PERIOD = 60 # Jeda minimal antar email (detik)


def dapatkan_info_geolokasi(ip_target):
    # Kalau IP-nya lokal (127.0.0.1 atau tidak ada IP), kita skip
    if ip_target == "local" or not ip_target:
        return "Akses Fisik (Lokal)"
    
    try:
        # Tembak API untuk ambil data lokasi
        url = f"http://ip-api.com/json/{ip_target}"
        response = requests.get(url, timeout=10).json()
        
        if response['status'] == 'success':
            return (f"📍Lokasi: {response['city']}, {response['regionName']},{response['country']}"\n 
            f"🏢 ISP: {response['ISP']}"\n 
            f"🌐 Koordinat: {response['Lat']}, {response['lon']}")
        else:
            return "Gagal melacak lokasi (IP tidak valid)."
    except Exception as e:
        return f"Gagal terhubung ke layanan geolokasi: {e}"
def buat_pdf(file_log, file_pdf):
    # Cek dulu filenya ada tidak? Kalau tidak ada, jangan paksa baca.
    if not os.path.exists(file_log):
        print(f"⚠️ Waduh pace, file {file_log} belum ada. Kita buat file kosong dulu ya.")
        with open(file_log, "w") as f:
            f.write("Belum ada catatan serangan baru.\n")
        
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("helvetica", size=10)
    
    #Baca file log dan masukkan ke PDF
    with open(file_log, "r") as f:
        for line in f:
            # Gunakan encode('latin-1', 'replace').decode('latin-1')
            # Supaya PDF tidak error kalau ada karakter aneh
            clean_line = line.encode('latin-1', 'replace').decode('latin-1')
            pdf.cell(200, 10, txt=clean_line.strip(), new_x="LMARGIN", new_y="NEXT")
    
    pdf.output(file_pdf)

def kirim_notifikasi_aman(pesan_log):
    #print("Debug: Fungsi kirim email sedang dipanggil....")
    global last_email_time
    current_time = time.time()
    
    # Cek apakah sudah melewati masa tunggu (cooldown)
    if current_time - last_email_time > COOLDOWN_PERIOD:
        # STEP 1: Buat PDF fulu (Masak makanannya dulu)
        filename_pdf = "Laporan_keamanan.pdf"
        buat_pdf("log_serangan.txt", filename_pdf)
        
        #STEP 2: Siapkan amplop email (Bungkus ke kotak)
        message = MIMEMultipart()
        message["subject"] = "⚠️ PERINGATAN PACE: Deteksi Serangan!"
        message["From"] = SENDER_EMAIL
        message["To"] = RECEIVER_EMAIL
        
        body = f"Pace, cek lampiran PDF untuk detail serangan."
        message.attach(MIMEText(body, "plain", "utf-8"))
        
        # STEP 3: Masukkan PDF ke lampiran
        if os.path.exists(filename_pdf):
            # Buka file dalam mode binary (rb)
            with open(filename_pdf, "rb") as attachment:
                part = MIMEBase("application", "pdf") # Ganti jadi pdf
                part.set_payload(attachment.read())
            
            encoders.encode_base64(part)
            
            # Kasih nama filenya buat di email
            part.add_header(
                "Content-Disposition",
                f'attachment; filename="{filename_pdf}"',
            )
            
            # Gabungkan file ke pesan utama
            message.attach(part)
        
        # STEP 4: Kirim (Antar ke kantor pos/google)
        try:
            context = ssl.create_default_context()
            with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=context, timeout=15) as server:
                #print("DEBUG: Sedang mencoba login ke Google...")
            
                server.login(SENDER_EMAIL, APP_PASSWORD)
                #print("DEBUG: Login berhasil, mengirim pesan...")
                
                server.send_message(message)
                    
            print("✅ Email + Laporan PDF Berhasil dikirim!")
            last_email_time = current_time # Reset waktu kirim terakhir
        except Exception as e:
            print(f"❌ Gagal kirim: {e}")
    else:
        print("🕒 Mode Cooldown: Serangan dicatat ke log lokal saja (mencegah spam email).")


# --- MONITOR LOG ---
log_file = "/var/log/auth.log"

print("--- Memulai Pemantauan Log (Tekan Ctrl+C untuk berhenti) ---")

try:
    with open(log_file, "r") as f:
        # Pindah ke baris paling akhir supaya tidak baca log lama
        f.seek(0,2)
        
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5) # Tunggu log baru masuk
                continue
            
            # Cek kalau ada kata kunci kegagalan
            if "FAILED" in line or "authentication failure" in line:
                fail_count += 1
                
                # 1. Cari IP Penyerang
                import re
                ip_match = re.search(r'rhost=([\d\.]+), line')
                attacker_ip = ip_match.group(1) if ipmatch else "local"
                
                # 2. Ambil Info Lokasi (Panggil fungsi yang tong buat tadi)
                info_lokasi = dapatkan_info_geolokasi(attacker_ip)
                
                # 3. Gabungkan pesan log asli dengan geolokasi
                pesan_lengkap = f"{line.strip()}\n{info_lokasi}"
                
                print(f"🚩 Deteksi kegagalan ke-{fail_count}: {pesan_lengkap}")
                
                # 4. Simpan ke file log_serangan.txt
                with open("log_serangan.txt", "a") as f_out:
                    # Tambahkan ctime() untuk waktu dan pembata '---'
                    f_out.write(f"[{time.ctime()}] {pesan_lengkap}\n---\n")
                
                # 5. Kirim email kalau sudah cukup banyak gagalnya
                if fail_count >= MAXFAILURES:
                    kirim_notifikasi_aman(f"Ada {fail_count} percobaan login gagal.\n\nDEtail Terakhir:\n{pesan_lengkap}")
                    
                
                # Simpan ke file lokal (selalu dilakukan)
                with open("log_serangan.txt", "a") as f_out:
                    f_out.write(f"[{time.ctime}] {line.strip()}\n")
                    
                # Kirim email hanya jikasudah mencapai ambang batas
                if fail_count >= MAX_FAILURES:
                    kirim_notifikasi_aman(f"Ada {fail_count} percobaan login gagal terdeteksi.")
                    fail_count = 0 # Reset hitungan setelah kirim email

except KeyboardInterrupt:
    print("\nSistem berhenti.")
