# ZNetwork — Internet Service Scanner

ZNetwork és una plataforma local per inventariar serveis de xarxa en rangs IP propis o amb autorització explícita. Aquesta primera versió combina ZMap, FastAPI, PostgreSQL, Redis i Grafana, i s'executa amb Docker Compose dins de WSL2 (Ubuntu 22.04) a Windows 11.

> **Ús responsable:** no utilitzis aquesta eina per escanejar rangs públics, tercers o Internet sencer sense autorització expressa. ZMap envia paquets reals a tots els hosts del rang seleccionat. Comença en un laboratori propi i amb un rang petit. Respecta les polítiques del proveïdor d'Internet, les xarxes de destí i la legislació aplicable.

## 1. Arquitectura

| Servei | Funció | Accés |
|---|---|---|
| ZMap worker | Descobreix hosts que responen al port TCP seleccionat | Intern |
| FastAPI | API per crear i consultar tasques d'escaneig | http://localhost:8000/docs |
| PostgreSQL 16 | Desa escanejos i resultats | localhost:5432 (només loopback) |
| Redis 7 | Servei auxiliar preparat per a futures cues | Intern |
| Grafana 11 | Dashboard amb dades de PostgreSQL | http://localhost:3000 |

El worker ZMap és opcional i està desactivat per defecte. El dashboard inclou panells bàsics per a escanejos, deteccions, IPs úniques, estats i últims treballs. Aquesta versió encara no incorpora ZGrab2 ni identifica banners, versions o tecnologies dels serveis: ZMap només comprova la resposta al port TCP indicat.

## 2. Requisits previs

- Windows 11 amb WSL2 habilitat.
- Ubuntu 22.04 instal·lat a WSL2.
- Docker Engine accessible des de la terminal d'Ubuntu.
- Plugin Docker Compose v2 (`docker compose`).
- Connexió a Internet per descarregar les imatges Docker.

Comprova-ho des d'Ubuntu:

```bash
docker --version
docker compose version
docker info
```

Si Docker està instal·lat a Windows amb Docker Desktop, activa la integració WSL per a la distribució Ubuntu. Si utilitzes Docker Engine directament a WSL, assegura't que el servei Docker està en marxa.

## 3. Descarregar el projecte

Des de la terminal d'Ubuntu:

```bash
cd ~
git clone https://github.com/maarccorresa/znetwork.git
cd znetwork
```

Si no tens Git:

```bash
sudo apt update
sudo apt install -y git
```

## 4. Configurar les variables d'entorn

Crea el fitxer local `.env` a partir de la plantilla:

```bash
cp .env.example .env
nano .env
```

Canvia obligatòriament les contrasenyes:

```dotenv
POSTGRES_DB=internet_scanner
POSTGRES_USER=scanner
POSTGRES_PASSWORD=posa_una_contrasenya_llarga_i_unica

GRAFANA_USER=admin
GRAFANA_PASSWORD=posa_una_altra_contrasenya_llarga

ALLOWED_CIDRS=192.0.2.0/24
MAX_SCAN_RATE=100
```

- `POSTGRES_PASSWORD`: contrasenya de PostgreSQL.
- `GRAFANA_PASSWORD`: contrasenya d'administració de Grafana.
- `ALLOWED_CIDRS`: llista de xarxes autoritzades, separades per comes.
- `MAX_SCAN_RATE`: límit màxim de paquets per segon acceptat per l'API i el worker.

El valor `192.0.2.0/24` és un rang reservat per a documentació (TEST-NET-1), no és una xarxa real per fer proves. Substitueix-lo per un rang del teu laboratori que controlis o tinguis autoritzat. No pugis mai el fitxer `.env` a GitHub: ja està inclòs al `.gitignore`.

La primera versió limita els escanejos a xarxes `/24` o més petites (prefix `/24` fins a `/32`). Això evita que una petició accidental cobreixi rangs massa grans.

## 5. Arrencar els serveis

Des de la carpeta arrel del repositori:

```bash
docker compose up -d --build
```

Comprova l'estat:

```bash
docker compose ps
```

Consulta els logs:

```bash
docker compose logs -f
```

Per veure només l'API:

```bash
docker compose logs -f api
```

## 6. Obrir el dashboard i l'API

- **Grafana:** http://localhost:3000
  - Usuari: el valor de `GRAFANA_USER`.
  - Contrasenya: el valor de `GRAFANA_PASSWORD`.
  - Obre la carpeta **Internet Scanner** i el dashboard **ZNetwork · Overview**.
- **Documentació de l'API:** http://localhost:8000/docs
- **Comprovació de salut:** http://localhost:8000/health

Grafana té configurada automàticament la connexió a PostgreSQL i carrega un dashboard inicial. Els panells mostraran zero fins que hi hagi dades.

## 7. Verificar la instal·lació

Comprova que l'API pot connectar-se a PostgreSQL:

```bash
curl http://localhost:8000/health
```

Consulta les estadístiques:

```bash
curl http://localhost:8000/api/stats
```

Llista els escanejos:

```bash
curl http://localhost:8000/api/scans
```

## 8. Crear una tasca d'escaneig

L'API només accepta objectius inclosos a `ALLOWED_CIDRS`. La petició crea una tasca a PostgreSQL; no inicia el worker automàticament.

Exemple de petició (substitueix el rang per un rang autoritzat configurat al `.env`):

```bash
curl -X POST http://localhost:8000/api/scans \
  -H 'Content-Type: application/json' \
  -d '{"target_cidr":"192.0.2.0/24","port":443,"packets_per_second":10}'
```

Paràmetres:
- `target_cidr`: xarxa que tens autorització per escanejar.
- `port`: port TCP a comprovar (1–65535).
- `packets_per_second`: velocitat sol·licitada, que no pot superar `MAX_SCAN_RATE`.

Amb el CIDR de documentació per defecte, aquesta petició serveix només per verificar la validació i la creació de la tasca. No esperis trobar serveis reals.

## 9. Activar el worker ZMap (només quan estigui autoritzat)

Abans d'activar-lo:
1. Configura `ALLOWED_CIDRS` amb un rang propi o amb autorització explícita.
2. Comprova que el rang i el port són correctes.
3. Mantén una velocitat baixa (`MAX_SCAN_RATE`) per a les primeres proves.
4. Tingues en compte que el worker necessita accés a paquets raw.

Construeix i inicia el worker:

```bash
docker compose --profile scanner up -d --build zmap-worker
```

Comprova els logs:

```bash
docker compose logs -f zmap-worker
```

El worker utilitza `network_mode: host` i les capacitats `NET_RAW` i `NET_ADMIN`. La disponibilitat del mode host i l'accés a raw sockets poden variar segons la versió i configuració de Docker/WSL2. PostgreSQL publica el port `5432` només a `127.0.0.1` del host perquè el worker en mode host hi pugui connectar. Si el worker no pot connectar-se a la base de dades o no pot obrir raw sockets, revisa els logs i la configuració de xarxa de Docker/WSL.

Quan el worker està actiu, processa les tasques `queued` que hi ha a PostgreSQL i desa les IPs que responen al port seleccionat a `scan_results`.

## 10. Aturar i reiniciar

Aturar contenidors sense esborrar dades:

```bash
docker compose down
```

Tornar a arrencar:

```bash
docker compose up -d
```

Actualitzar imatges i reconstruir:

```bash
docker compose pull
docker compose up -d --build
```

Eliminar també les dades persistents (acció irreversible):

```bash
docker compose down -v
```

Aquesta última ordre elimina els volums de PostgreSQL, Redis i Grafana.

## 11. Estructura del repositori

```text
znetwork/
├── docker-compose.yml
├── .env.example
├── .gitignore
├── README.md
├── backend/
│   ├── Dockerfile
│   ├── requirements.txt
│   └── app/
│       └── main.py
├── database/
│   └── init.sql
├── scanner/
│   ├── Dockerfile
│   └── worker.py
└── grafana/
    ├── dashboards/
    │   └── overview.json
    └── provisioning/
        ├── dashboards/
        │   └── provider.yml
        └── datasources/
            └── postgres.yml
```

## 12. Limitacions conegudes i següents passos

Aquesta és la base inicial del projecte, no un Shodan complet.

- ZMap descobreix respostes TCP al port seleccionat; no fa inventari de tots els ports automàticament.
- ZGrab2 encara no està integrat. Per tant, no hi ha banners, certificats TLS ni identificació de versions.
- Redis està preparat al desplegament però encara no participa en el processament de tasques.
- L'API no té autenticació; mantén-la en un entorn local i no l'exposis a Internet.
- El dashboard és inicial i es pot ampliar amb filtres, detalls d'IP, ports més comuns i evolució temporal.

Pròximes millores: integrar ZGrab2 per enriquir els serveis detectats, afegir autenticació a l'API, gestionar millor les cues i ampliar els panells de Grafana.
