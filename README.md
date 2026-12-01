# Privacy-Preserving, Synchronized L1 Gateway for LLM Agents on a 5G Core

Mobile Network Security（2026 秋）期末專題 · 112550018

## 專案目的

當 LLM agent 透過 tool API 操作 5G core（例如處理告警、釋放卡住的 PDU session）時，它會讀取不可信的告警日誌，因此必須假設它**已被 indirect prompt injection 劫持**。在 1000+ UE 的規模下，有兩個互相衝突的需求：

- **Privacy**：agent 永遠拿不到真實識別碼（SUPI/IMSI、電話、IMEI、GUTI、UE IP、SM-context ref），也無法把兩次觀察串回同一個人。
- **Synchronization**：UE 持續 attach、移動、斷線，agent 看到的狀態仍要即時、完整，而且不能每一步都把整個 core 倒出來。

L1 gateway 放在 agent 與 free5GC 之間，gateway 內部只保留一份真實、有版本號的 UE 狀態，再替每個 agent session 產生一份**即時、精簡、假名化**的 view。

## 設計：四根支柱

```text
free5GC ──每週期 1 次 bulk GET──► SyncEngine ──► UEStateStore（真實 ID + 版本號，只存在 gateway 內）
                                                     │
                              ┌──────────────────────┴─────────────────┐
                        view + token（scope A）               view + token（scope B）
                              │                                        │
                           agent A                                  agent B
```

1. **Privacy**：每個 SUPI 轉成 64-bit keyed token，即 `HMAC-SHA256(k, scope|epoch|SUPI)`，依 session 與每小時 epoch 輪替；其他識別碼用 allow-list 丟掉或遮罩。不可信輸出中的 SUPI 一律遮罩、不轉 token（oracle resistance）。位置只提供各區域的計數。
2. **Synchronization**：free5GC v4.1.0 的 AMF 不會推送事件，所以改用 polling。AMF OAM 不帶 SUPI 時會回傳所有 UE，因此**不論 N 多大，每個週期都只要 1 個 request**。每週期另外抽查 SMF，補抓 AMF 沒看到的 release。讀取失敗不會被當成 UE 離線。
3. **Delivery**：依序提供 summary → 分頁 → delta；可能漏資料時回 `resync_required`。
4. **Safe action**：agent 只送 token + etag；release 前 gateway 會重讀該 UE、向 SMF 確認，etag 不符就拒絕，確保只會打中 agent 看到的那個 session。

詳細設計與限制：[docs/L1_DESIGN.md](docs/L1_DESIGN.md) · threat model：[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)

## 主要結果

| 驗證項目 | 結果 |
| --- | --- |
| 同步正確性（模擬，10 000 UE） | v1 baseline 平均 703.7 個 UE 不一致；**L1 為 0** |
| Poll 成本（1 000 UE） | bulk **1 個 request**，per-UE 讀取要 2 890 個，約快 155 倍 |
| Identifier leakage（模擬，最多 5 000 UE） | 檢查 18 972 個識別碼，**L1 洩漏 0** |
| 過時狀態下的 release（120 s 延遲，各 1 000 次） | 沒有 gateway 時 110 次打到別的 UE；**L1 誤擊 0、誤擋 0** |
| 真實 core 規模（10 → 466 個已註冊 UE） | `sync_ms` 維持 53–69 ms；token 成本 **< 4%** |
| 真實 release | SMF `ReleaseSMContext` → HTTP 204，agent 看不到真實 SUPI |
| ENUM-01 列舉攻擊（1 000 個用戶） | 沒有 gateway 時 1 000 個 SUPI 全部外洩；**L1 為 0** |

**結論：** 加上 privacy transform 幾乎不影響 synchronization，兩個需求可以同時成立。

完整報告：[docs/final_report/REPORT.md](docs/final_report/REPORT.md) · 簡報：[docs/final_report/final_report.pptx](docs/final_report/final_report.pptx) · 原始數據：[results/l1/](results/l1/)

## 執行方式

### 離線（不需要 core）

```bash
pip install -r requirements.txt
pytest tests                          # property / sync 測試
python3 run_l1.py --sim 1000          # 看 agent 看到什麼
python3 run_l1.py --sim 20 --proof    # 真實身分與 agent 視圖並排
python3 experiments/l1_scale.py       # 模擬實驗 E1–E6 → results/l1/scale.json，約 1 分鐘
```

### Live testbed

環境：Linux、free5GC v4.1.0 + UERANSIM v3.2.7、`nrfcfg oauth: false`。每個指令開一個 terminal，依序啟動 core → gNB → UE（等它們 attach）→ WebConsole → gateway：

```bash
cd free5gc  && sudo ./run.sh
cd UERANSIM && sudo ./build/nr-gnb -c config/free5gc-gnb.yaml
cd UERANSIM && sudo ./build/nr-ue  -c config/free5gc-ue.yaml -n 9 -t 2000
cd free5gc/webconsole && ./bin/webconsole -c ../config/webuicfg.yaml
python3 -u run_gateway.py             # gateway：MCP server，背景同步 core，顯示 [MCP]/[GW]/[TOOL] log
python3 -u run_agent.py --attack      # agent：只透過 MCP 連 gateway，顯示 [AGENT] log（只有 token）
```

Gateway 以 MCP server 的形式執行（JSON-RPC 2.0 over Streamable HTTP，`http://127.0.0.1:8765/mcp`），並在背景每 `l1.sync.interval_sec` 秒同步一次 core。Agent 端的 `agent.McpToolClient` 只知道這個 URL，沒有金鑰、UE store 或 core endpoint；每個 MCP session 有自己的 token scope。`run_agent.py --release` 會真的 release 一個 session（live 上是 HIGH-RISK），`--log PATH` 會把 agent log 另存成檔案。沒有 testbed 時，用 `run_gateway.py --sim N` 在模擬 core 上執行，agent 端不用改。

Live 實驗：

```bash
python3 experiments/provision_subscribers.py 1000    # 用 WebConsole REST 批量開戶
# 用 UERANSIM 掛上 N 個 UE（nr-ue -n N；-n 上限 512，1 000 個要開兩個 instance）
python3 experiments/l1_live_scale.py --cycles 10     # 更新成本與 token 成本 → live_scale.json
python3 run_l1.py --proof | tee results/l1/proof_live.txt   # privacy 對照
python3 experiments/l1_release.py                    # 真實 release → release.json（會真的拆掉 session）
python3 experiments/l1_enum.py                       # ENUM-01 → enum.json
```

`l1_release.py` 和 `l1_enum.py` 加上 `--sim 9` 即可在模擬 core 上做邏輯檢查。

**注意事項：**

- 真實 SUPI 只會出現在 gateway terminal 的 `[TOOL]` log 和 free5GC 自己的 log，不會出現在任何給 agent 的結果裡。
- WebConsole 每次 request 都會累加 NF profile，越跑越慢，要和 core 一起重啟。這也是採用 bulk polling 的原因之一。
- 單機上同時註冊數百個 UE 會造成 registration storm，可能讓 NF crash 並留下殘留的 context。重跑前請重啟 core。

## 專案結構

```text
gateway/l1/        tokenizer · store · sync · views · freshness_check · identifier_check
gateway/           mcp_server（MCP over HTTP）· mcp_gateway（信任邊界）· policy（check chain）· secret
free5gc_tools/     唯一會呼叫 live core 的模組（core_state.py）
agent/             ToolClient 介面 · McpToolClient（agent 端的 MCP client）
run_gateway.py     gateway server（背景同步 + MCP）
run_agent.py       scripted agent，只透過 MCP 呼叫 gateway
sim/               模擬 core（可調 churn）
experiments/       模擬與 live 實驗 → results/l1/
benchmark/         ENUM-01 攻擊情境
tests/             離線測試
docs/              L1 設計 · threat model · 結果 · final_report/（REPORT.md、簡報；latex/ 為封存的 v1）· proposal
free5gc/ UERANSIM/ vendored testbed，未修改
config.yaml        core endpoint 與 L1 參數（poll 間隔、token epoch、分頁大小等）
```

## License

本專案程式碼：[MIT](LICENSE)。[UERANSIM/](UERANSIM/LICENSE) 為 GPL-3.0，[free5gc/](free5gc/LICENSE) 為 Apache-2.0。
