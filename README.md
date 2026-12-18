# ZNetwork — Internet Intelligence Search

ZNetwork és una plataforma local per cercar informació de serveis exposats a Internet i mantenir un índex propi de les observacions importades. La cerca global es fa a través de la API oficial de Shodan (dades que Shodan ja ha recollit), no enviant trànsit d'escaneig indiscriminat a totes les IP públiques.

> **Ús responsable:** les cerques globals consulten el conjunt de dades del proveïdor i estan subjectes al seu pla, límits i termes d'ús. L'escaneig actiu amb ZMap continua limitat a xarxes pròpies o amb autorització explícita. No configuris `0.0.0.0/0` ni utilitzis el worker com a escàner indiscriminat d'Internet.

## 1. Què incorpora aquesta versió

- Cerca global de serveis mitjançant la API oficial de Shodan.
- Consulta d'informació d'un host per IP.
- Importació automàtica dels resultats consultats a PostgreSQL.
- Índex local per cercar observacions ja importades per text, port i país.
- Estadístiques d'hosts, serveis, proveïdors i ports més comuns.
- API FastAPI amb documentació interactiva.
- ZMap es manté com a eina separada per a escanejos autoritzats i petits rangs.
- Grafana, PostgreSQL i Redis es mantenen al desplegament.

Això et dona una base de cercador tipus Shodan, però les dades globals provenen de Shodan. No és encara un motor propi de crawling global ni una còpia de tota la base de dades de Shodan.

## 2. Arquitectura

| Servei | Funció |
|---|---|
| FastAPI | API de cerca global, consulta d'IP i cerca local |
| Shodan API | Font externa de dades globals |
| PostgreSQL | Índex local d'hosts i serveis importats |
| Redis | Preparat per a cues futures |
| Grafana | Dashboards |
| ZMap worker | Escanejos actius només en rangs autoritzats |

## 3. Requisits

- Windows 11 + WSL2 Ubuntu 22.04.
- Docker Engine o Docker Desktop amb integració WSL.
- Docker Compose v2.
- Clau d'API de Shodan: https://account.shodan.io/

## 4. Instal·lació

```bash
git clone https://github.com/maarccorresa/znetwork.git
cd znetwork
cp .env.example .env
nano .env
```

Configura les contrasenyes i la clau de Shodan:

```dotenv
POSTGRES_DB=internet_scanner
POSTGRES_USER=scanner
POSTGRES_PASSWORD=posa_una_contrasenya_llarga
GRAFANA_USER=admin
GRAFANA_PASSWORD=posa_una_altra_contrasenya
SHODAN_API_KEY=LA_TEVA_API_KEY
ALLOWED_CIDRS=192.0.2.0/24
MAX_SCAN_RATE=100
```

No pugis mai el fitxer `.env` a GitHub.

Arrenca els serveis:

```bash
docker compose up -d --build
docker compose ps
```

L'API crea automàticament la taula d'índex local quan arrenca.

## 5. Utilitzar la cerca global

Documentació interactiva: http://localhost:8000/docs

Cerca a la base de dades global de Shodan:

```bash
curl -G "http://localhost:8000/api/intel/search" \
  --data-urlencode "q=nginx country:ES"
```

La resposta inclou el total de resultats de Shodan, la pàgina consultada i els serveis retornats. Les observacions es guarden a PostgreSQL perquè després les puguis consultar localment.

Consulta un host concret:

```bash
curl http://localhost:8000/api/intel/hosts/8.8.8.8
```

## 6. Cercar dins del teu índex local

Cercar producte o banner:

```bash
curl -G "http://localhost:8000/api/intel/index" \
  --data-urlencode "q=nginx"
```

Filtrar per port i país:

```bash
curl "http://localhost:8000/api/intel/index?port=443&country=ES"
```

Estadístiques de l'índex:

```bash
curl http://localhost:8000/api/intel/stats
```

## 7. Endpoints disponibles

| Mètode | Endpoint | Funció |
|---|---|---|
| GET | `/health` | Estat de l'API i connexió a DB |
| GET | `/api/intel/search?q=...` | Cerca al dataset global de Shodan i importa resultats |
| GET | `/api/intel/hosts/{ip}` | Consulta un host a Shodan i importa serveis |
| GET | `/api/intel/index` | Cerca a l'índex local |
| GET | `/api/intel/stats` | Estadístiques de l'índex local |
| GET | `/api/scans` | Historial d'escanejos ZMap |
| POST | `/api/scans` | Crea una tasca d'escaneig autoritzat |
| GET | `/api/stats` | Estadístiques dels escanejos ZMap |

## 8. ZMap: escanejos actius autoritzats

ZMap no s'utilitza per descobrir indiscriminadament totes les IP públiques. Continua restringit a xarxes configurades a `ALLOWED_CIDRS` i a prefixos /24 o més petits.

Per activar el worker en un laboratori o rang amb permís explícit:

```bash
docker compose --profile scanner up -d --build zmap-worker
docker compose logs -f zmap-worker
```

La tasca es crea a través de `POST /api/scans`. No activis el worker si no tens autorització sobre el rang objectiu.

## 9. Grafana

- URL: http://localhost:3000
- Usuari i contrasenya: els configurats al fitxer `.env`.

Els dashboards existents continuen orientats als escanejos ZMap. La següent millora serà afegir panells per a l'índex global importat: serveis per port, països, productes i evolució temporal.

## 10. Notes importants

- La cerca global depèn de la subscripció i dels crèdits/límits de la teva API de Shodan.
- ZNetwork no descarrega automàticament tota la base de dades de Shodan; consulta i indexa els resultats que demanes.
- Les observacions locals són una còpia de les dades retornades per l'API en el moment de la consulta.
- L'API no té autenticació d'usuari. Mantén-la en local i no l'exposis directament a Internet.
- Si canvies `database/init.sql`, les bases de dades ja inicialitzades no tornen a executar aquest fitxer. La nova taula d'intel·ligència es crea també automàticament en iniciar l'API.

## 11. Properes millores

- Integració d'altres proveïdors de dades globals, com Censys.
- Pàgina web de cerca amb filtres i fitxes de cada host.
- Històric de canvis per host i servei.
- Importació programada de dades, respectant els permisos i límits de cada proveïdor.
- Autenticació, rols i protecció de l'API.
- Dashboards de Grafana específics per a intel·ligència global.
