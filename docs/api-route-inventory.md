# HTTP route inventory

Server 2.5.4, Windows inventory branch. Prefix entries include parameterized handlers.

| Method | Route or parameterized prefix |
|---|---|
| POST | `/api/v1/inventory` |
| POST | `/api/v1/client/enroll` |
| GET | `/api/v1/client-package/update-download` |
| POST | `/api/v1/server/login` |
| GET | `/api/v1/clients` |
| GET | `/api/v1/clients/` |
| DELETE | `/api/v1/clients/` |
| PUT | `/api/v1/clients/` |
| POST | `/api/v1/client-install` |
| POST | `/api/v1/client-uninstall` |
| GET | `/api/v1/client-install` |
| DELETE | `/api/v1/client-install` |
| GET | `/api/v1/client-install/` |
| GET | `/api/v1/client-updates` |
| GET | `/api/v1/client-updates/credentials` |
| POST | `/api/v1/client-updates/credentials` |
| GET | `/api/v1/client-updates/schedule` |
| POST | `/api/v1/client-updates/schedule` |
| GET | `/api/v1/client-package` |
| POST | `/api/v1/client-package/configure` |
| GET | `/api/v1/client-package/download` |
| GET | `/api/v1/server/certificate` |
| POST | `/api/v1/server/certificate` |
| DELETE | `/api/v1/server/certificate` |
| GET | `/api/v1/server/certificate/history` |
| DELETE | `/api/v1/server/certificate/history/` |
| GET | `/api/v1/server/settings` |
| POST | `/api/v1/server/settings` |
| GET | `/api/v1/ad/computers` |
| GET | `/api/v1/server/admin-password` |
| POST | `/api/v1/server/admin-password` |
| POST | `/api/v1/server/logout` |
| GET | `/api/v1/server/ingestion-token` |
| POST | `/api/v1/server/ingestion-token/regenerate` |
| GET | `/api/v1/server/enrollment-token` |
| POST | `/api/v1/server/enrollment-token/regenerate` |
| GET | `/api/v1/server/ingestion-rejections` |
| DELETE | `/api/v1/server/ingestion-rejections` |
| GET | `/api/v1/server/debug-log` |
| DELETE | `/api/v1/server/debug-log` |
| GET | `/api/v1/client-tokens` |
| DELETE | `/api/v1/client-tokens/` |
| GET | `/api/v1/licenses` |
| POST | `/api/v1/licenses` |
| PUT | `/api/v1/licenses/` |
| DELETE | `/api/v1/licenses/` |
| GET | `/api/v1/license-key-sources` |
| POST | `/api/v1/license-key-sources` |
| PUT | `/api/v1/license-key-sources/` |
| DELETE | `/api/v1/license-key-sources/` |

## Equipment register routes

| Method | Route |
|---|---|
| GET, POST | `/api/v1/assets` |
| GET, PUT | `/api/v1/assets/{id}` |
| GET, POST | `/api/v1/workplaces` |
| GET, PUT | `/api/v1/workplaces/{id}` |
| POST | `/api/v1/asset-transfers` |
| GET | `/asset-register.js` |
