## ✅ Security Gate PASSED — `secure-app`

| Critical | High | Medium | Low | Info | Risk score |
|---|---|---|---|---|---|
| 0 | 0 | 0 | 4 | 18 | 17.0 |

**Trạng thái công cụ:** gitleaks: ok, semgrep: ok, trivy: ok, zap: ok

0 lỗi được xác nhận bởi từ 2 công cụ trở lên; 0 lỗi đã chấp nhận rủi ro (baseline); giảm trùng lặp 24% (29 → 22).

| Điểm | Mức độ | Loại | Vị trí | Công cụ |
|---|---|---|---|---|
| 2.0 | low | other | `GET /ping` | zap |
| 2.0 | low | other | `GET /` | zap |
| 2.0 | low | other | `GET /openapi.json` | zap |
| 2.0 | low | other | `GET /search` | zap |
| 0.5 | info | other | `GET /743705418049692786` | zap |
| 0.5 | info | other | `GET /actuator/health` | zap |
| 0.5 | info | other | `GET /computeMetadata/v1/` | zap |
| 0.5 | info | other | `GET /files` | zap |
| 0.5 | info | other | `GET /files/` | zap |
| 0.5 | info | other | `GET /latest/meta-data/` | zap |