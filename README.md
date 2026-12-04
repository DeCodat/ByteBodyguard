# ByteBodyguard

Platforma de analiza statica, detectie euristica si triaj threat intelligence (fara executia codului) containerizata cu Docker Compose.

## Arhitectura
- Nginx (nginx:alpine): reverse proxy pe portul 80, limitare dimensiune upload (25 MB) si servire fisiere statice (frontend/).
- Backend (FastAPI / Python 3.11): analiza statica (magic bytes, entropie Shannon, reguli regex mapate pe MITRE ATT&CK, decodare Base64, inspectie arhive ZIP, extractie IOC-uri), autentificare (PBKDF2-SHA256 + salt, cookie HttpOnly) si integrare Gemini AI cu fallback automat intre modele.
- Database (PostgreSQL 16): stocare persistenta pentru users, sessions si scan_history.

## Rulare locala cu Docker
1. Cloneaza repository-ul si intra in folder:
   git clone https://github.com/DeCodat/ByteBodyguard.git
   cd ByteBodyguard
2. Creeaza fisierul .env pornind de la .env.example si adauga GEMINI_API_KEY:
   Copy-Item .env.example .env
3. Porneste serviciile:
   docker compose up -d --build
4. Deschide http://localhost in browser.

Nota: Detectia statica este euristica si nu inlocuieste o solutie antivirus completa sau analiza dinamica in sandbox.

