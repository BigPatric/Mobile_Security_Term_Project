# A Privacy-Preserving, Synchronized L1 Gateway for LLM Agents on a 5G Core

**Mobile Network Security（2026 秋）期末專題報告**
Hsin-Ze Wu（112550018）· 指導教授：Prof. Chi-Yu Li
GitHub：[github.com/BigPatric/Mobile_Security_Term_Project](https://github.com/BigPatric/Mobile_Security_Term_Project)

---

## 摘要

電信業者開始讓 LLM agent 透過呼叫 5G core API（當作 tool）來處理網路維運工作，例如分流告警、釋放卡住的 session。這類 agent 會讀取不可信的文字（告警日誌），因此必須假設它可能被 indirect prompt injection 劫持；而且任何能讀到 agent 輸入的人，也能讀到 agent 看到的所有東西。一個天真的 agent 面對 1000+ UE 的 core 時，同時有兩個問題：它**絕不能持有真實的用戶身分**，但又需要一份**即時的狀態**，而這些 UE 會持續 attach、移動、斷線。

這兩個目標互相拉扯：privacy 希望識別碼會變動、不帶任何資訊；synchronization 希望識別碼固定不變、狀態完整。本專題實作一個 **L1 gateway** 來化解這個衝突：在 gateway *內部*保留一份真實、有版本號的 UE 狀態，再交給每個 agent session 一份*假名化、精簡*的 view。我們在模擬 core（9 到 10 000 個 UE）以及實機 free5GC v4.1.0 + UERANSIM v3.2.7 testbed 上評估。Identifier leakage 在所有規模下都從 100% 降到 0%；不論 UE 數量多少，每個週期只需一次 bulk poll 就能讓 view 保持即時（1 個 request 對比數千個）；透過 gateway 發出的 release 要嘛打中 agent 看到的那個 session，要嘛什麼都不做，在各種延遲下 1000 次試驗皆 0 誤擊。在實機 core 上，真實 SUPI 只出現在 gateway 自己的 log，從未出現在任何給 agent 的結果裡。把實機 testbed 擴展到它能註冊的最大規模（10 到 297 個 UE），更新路徑維持平坦（每週期一次 bulk poll 加上固定 10 次 SMF 抽查，不論 N 都是 44–54 ms），每個用戶的 token 成本不到一個週期更新時間的 3%。因此**加上 privacy transform 不會拖累 synchronization**，這正是本報告要回答的核心問題。

> **範圍說明。** 本專題早期版本提出三層架構（L1 tokenization、L2 taint tracking、L3 procedure/rate verifier）。本報告刻意收斂到 **L1**，在大規模與實機環境下深入研究。三層架構的 prototype 封存於 git commit `03a6e45` 以及 `docs/final_report/latex/`。

---

## 1. 問題與範圍

**動機。** 標準組織已在定義 AI/ML 驅動的網路管理與自動化 [2][3]，研究也已把 LLM agent 放進行動網路的 core [11]；MCP [12] 這類 tool 協定讓 agent 能直接呼叫 core 的管理 API。但 agent 會讀取不可信的文字，而 indirect prompt injection 已被證實能劫持 LLM 應用 [5]，並在正式產品中造成資料外洩 [6]。另一方面，3GPP 把 SUPI 視為必須保護的身分，連在空中介面上都以 SUCI 加密傳送 [4]；把它交給一個可能被劫持的 agent，等於繞過了這層保護。

**情境。** 一個 LLM agent 透過 tool 介面（MCP 風格的邊界 [12]）操作 5G core。它可以讀告警日誌、查詢用戶／session 狀態、列出用戶，並觸發 network-initiated PDU-session release。Core 是 free5GC [13]，agent 只能透過 gateway 看到它。

**兩個互相衝突的需求。**

1. **Privacy。** Agent 永遠不能得知任何真實識別碼（SUPI/IMSI、電話號碼、IMEI、GUTI、UE IP、SM-context reference），也不能得到任何能把兩次觀察串回同一個人的資訊。這延續了 3GPP 對 SUPI 的保護要求 [4]。
2. **Synchronization。** 在 1000+ UE 持續變動的情況下，agent 看到的狀態必須即時、完整，而且不能每一步都把整個 core 倒出來。

只做識別碼 tokenization、但每個 UE 個別重讀的設計無法 scale；做 bulk polling 卻洩漏識別碼的設計則不具 privacy。L1 必須兩者兼顧，此外還要讓 agent 能根據假名化的 view *採取行動*（release session），且不會打中錯的 UE。

---

## 2. Threat model

- **攻擊者。** Agent 透過它讀到的不可信文字（經由告警日誌的 indirect prompt injection [5][6]）被**完全劫持**。我們如同 CaMeL [9] 一樣不信任模型本身，防線放在模型之外。攻擊者能發出 agent 可發出的任何 tool call，並且**讀到 agent 看到的一切**：每個 view、分頁、delta、錯誤訊息與 etag。
- **先驗知識。** 知道 PLMN、知道 SIM 是依序編號的、知道*某一個*受害者的 IMSI 或電話號碼。攻擊者可以把已知的識別碼植入 agent 會讀的日誌。
- **受信任（不在範圍內）。** Gateway、core，以及它們的設定與 secret。我們不防禦被攻陷的 core、外洩的 master key 或 host OS。
- **明確的 non-goals。** (i) L1 *不*判斷一次 release 是否*正當*：被劫持的 agent 仍可 release 它合法看得到的 session，阻止這件事是已封存的 L2/L3 的工作。(ii) Timing／罕見屬性的關聯（受害者在已知時間 attach、獨特的 DNN+slice 組合）無法靠 rotation 或 scope 消除。(iii) 被遮罩的日誌會失去告警所指的 UE。(iv) 只有一個 AMF、一個 SMF。

完整的 threat → defense → test 對照：`docs/THREAT_MODEL.md`。

---

## 3. 設計

```
 free5GC ──每週期 1 次 GET──► SyncEngine ──► UEStateStore（真實 ID + 版本號）   共用，只存在 gateway 內
                                                 │
                         ┌───────────────────────┴──────────────────┐
                   view + token（scope A）              view + token（scope B）   每個 agent session 各一份
                         │                                          │
                      agent A                                    agent B
```

L1 在 gateway 內保留唯一一份權威、有版本號的 UE 狀態，再為每個 session 衍生出假名化的 view。四根支柱如下：

### 3.1 Privacy（`gateway/l1/tokenizer.py`、`views.py`）

- 每個 SUPI 轉成一個 **64-bit keyed token**，是 (key, session scope, epoch, SUPI) 的純函數。其他識別碼在 view 中一律**丟棄**（allow-list），在其他結果中則**遮罩**。
- **Unlinkability。** Token 與 session etag 依 session scope 及每小時 epoch 而不同，因此兩個 session、或昨天與今天，都無法用識別碼串接起來。分頁依 token 排序，所以列的順序不會洩漏 IMSI 排名。
- **Oracle resistance。** 出現在*不可信*結果中的識別碼會被**遮罩，而非 tokenize**：植入日誌的 SUPI 不會變成一個攻擊者可以比對的穩定 token。
- **位置。** 只提供各區域的 UE 計數，少於 5 個 UE 的區域會合併，單純的移動不會被回報為狀態變化。

### 3.2 Synchronization（`gateway/l1/sync.py`、`store.py`）

- **為什麼用 polling。** free5GC v4.1.0 [13] 的 AMF 會儲存 event-exposure subscription，但從不 POST 到 `EventNotifyUri`；不修改 core 就無法使用 push。
- **為什麼能 scale。** AMF OAM endpoint 不帶 SUPI 時會回傳所有已註冊 UE：**不論 N 多大，每週期只要 1 個 request**。
- **AMF/SMF 不一致。** 直接對 SMF 做 release 之後，AMF 仍會列出該 session。Gateway 會記住它看過已結束的 context，並且每週期在 SMF 抽查 `audit_per_cycle` 個 context，所以沒被看到的 release 會在 `sessions / audit_per_cycle` 個週期內被發現。
- **錯誤不等於空。** 讀取失敗或格式錯誤時不會移除任何東西；view 只會變舊並標記為 `stale`。單一 snapshot 中若有超過一半的 UE 消失，需要第二個 snapshot 確認。

### 3.3 Delivery

`get_network_summary`（固定大小）→ `list_ues`（每頁 50 個）→ `get_changes(cursor)`（每個有變動的 UE 只出現一次，且為最新狀態）。若 delta 超過 100 筆、cursor 太舊或 token 已 rotation，會回傳 `resync_required`，而不是送出過量資料或默默漏掉變化。

### 3.4 Safe action（`gateway/l1/freshness_check.py`）

Release 之前：若該 UE 的紀錄超過 1 s，就重讀這一個 UE；向 SMF 確認 context 是否還在；並要求 agent 提供它所看到 session 的 **etag**。檢查之後若 SM-context reference 有變，release 會被拒絕。Agent 只送出 token 與它看到的 etag；gateway 在內部把 token 對應回真實 SUPI，且絕不回傳。

---

## 4. 實作

- `gateway/l1/`：`tokenizer` · `store` · `sync` · `views` · `freshness_check` · `identifier_check`。
- `gateway/`：`mcp_gateway`（信任邊界，負責把參數 detokenize、把結果 tokenize／遮罩）· `policy`（每個 tool 的 check chain）· `secret` · `mcp_server`（MCP server [12]：JSON-RPC 2.0 over Streamable HTTP，每個 MCP session 一個獨立的 token scope）。
- `run_gateway.py` 以 server 形式執行 gateway，並在背景每 `interval_sec` 同步 core；`run_agent.py` 是只透過 MCP 呼叫 gateway 的 scripted agent（`agent/mcp_client.py`），agent 端只知道 gateway 的 URL。
- `free5gc_tools/core_state.py`：**唯一**會和 live core 溝通的模組，使用 free5GC 自己的 REST 介面：AMF `registered-ue-context`（bulk 與 per-UE）、SMF `ReleaseSMContext` 與 OAM session info，以及 host 層級的 data-plane ping。
- `sim/`：可調 churn 的模擬 core，用於規模研究；`agent/`：tool-client 介面。

模擬 core 與 live core 跑的是同一份 gateway 程式碼，只有 source adapter 不同。

---

## 5. 評估

### 5.1 實驗設定

模擬 core：`experiments/l1_scale.py`，9–10 000 個 UE，每個 UE 每秒的 churn 為 reg 0.002、session 0.005、cm-state 0.02、move 0.005（`results/l1/scale.json`）。Live core：free5GC v4.1.0 [13] + UERANSIM v3.2.7 [14]，`nrfcfg oauth: false`。用戶透過 WebConsole REST API 批量開戶（`experiments/provision_subscribers.py`）；以 UERANSIM 掛上真實 UE，並針對實際註冊成功的 UE 數量量測 gateway（`experiments/l1_live_scale.py` → `results/l1/live_scale.json`；性質驗證在 `results/l1/{proof_live,release,enum}`）。下文中的「v1」是只做 tokenization、每個 UE 個別重讀的 baseline；「no gateway」是直接存取 core。

在單機 testbed 上，註冊成功率會隨規模下降：UERANSIM 的 `-n` 上限為 512，而同時大量註冊造成的 registration storm 會讓唯一的 gNB 和 core 的 NF 飽和，因此嘗試 N 個 UE 只會有較少的成功註冊（例如嘗試 350 個 → 註冊 297 個）。所以 live 結果以**實際註冊數**作圖，1 000–10 000 的範圍則使用模擬 core。

### 5.2 Churn 下的同步正確性（E1）

多次執行下，每次平均的不一致 UE 數與 wrong-UE 紀錄數：

| UEs | v1 disagree | **L1 disagree** | v1 wrong-UE | **L1 wrong-UE** |
|----:|------------:|----------------:|------------:|----------------:|
| 100 | 0.0 | **0.0** | 0.0 | **0.0** |
| 1 000 | 8.7 | **0.0** | 4.6 | **0.0** |
| 5 000 | 176.1 | **0.0** | 93.1 | **0.0** |
| 10 000 | 703.7 | **0.0** | 374.9 | **0.0** |

L1 在任何規模下都不會和 core 不一致，也不會把 session 算到錯的 UE 上；per-UE baseline 的錯誤則隨 UE 數量增加。

### 5.3 Poll 成本與 staleness（E2）

| UEs | bulk req | bulk KB | bulk ms | per-UE req | per-UE ms |
|----:|---------:|--------:|--------:|-----------:|----------:|
| 1 000 | **1** | 273.9 | 8.1 | 2 890 | 2 528 |
| 5 000 | **1** | 1 382.6 | 33.4 | 14 487 | 12 775 |

不論 N 多大，每週期都只要 1 個 bulk request，在 1000 個 UE 時比 per-UE 快約 312 倍。Staleness 與 poll 間隔的關係：1 s → 1.23% 的讀取為 stale，2 s → 2.55%，5 s → 6.31%，30 s → 28.1%。2 s 的間隔（每分鐘 30 個 request）可把誤差維持在約 2.55%。

### 5.4 Delivery 大小（E3）

在 1000 個 UE 時：完整 dump 為 245 710 bytes；L1 的 **summary 只有 377 bytes**，每頁上限約 7.9 KB（共 18 頁），2 s 的 delta 平均 5 937 bytes，30 個週期中 **0 次強制 resync**。在 5000 個 UE 時則相反：每 2 s 預計 320 筆變動，超過 delta 上限 `max_changes`（100），因此 30 個週期**全部**回傳 `resync_required`（見 §6）。

### 5.5 Identifier leakage（E4）

送到 agent 手上的真實識別碼數量：

| UEs | no gateway | v1 | **L1** | 檢查的識別碼數 |
|----:|-----------:|---:|-------:|--------------------:|
| 100 | 289 | 189 | **0** | 378 |
| 1 000 | 2 889 | 1 889 | **0** | 3 778 |
| 5 000 | 14 486 | 9 486 | **0** | 18 972 |

L1 在任何規模下都零洩漏，baseline 的洩漏量則隨 UE 數量增加。

### 5.6 Staleness 下的安全 release（E5）

每種延遲各 1000 次 release 嘗試，比較 gateway 關閉與開啟：

| delay | off → 打到*別的* UE | on → 打到*別的* UE | on 誤擋 |
|------:|---------------------:|--------------------:|----------------:|
| 0 s | 0 | **0** | 0 |
| 10 s | 2 | **0** | 0 |
| 30 s | 13 | **0** | 0 |
| 120 s | 110 | **0** | 0 |

Gateway 關閉時，過時的 release 越來越容易打到*另一個* UE（120 s 時 1000 次中有 110 次）。有了 L1 的 etag binding，它**從不**打到別的 UE，也**從不**誤擋仍然有效的 session；當它看到的 session 已經消失時，就單純拒絕。

### 5.7 Gateway 延遲（E6）

每次呼叫的計算延遲在次毫秒到數毫秒之間：1000 個 UE 時，`get_ue` 0.07 ms、summary 0.61 ms、list-page 2.7 ms；5000 個 UE 時一個完整 poll 週期約 36 ms。在 **live** core 上，對 WebConsole 的真實 bulk GET 每週期約 **10–13 ms**（5.8 拆解表的 `bulk_ms` 欄）；加上每週期 10 次 SMF 抽查後，整個更新週期（`sync_ms`）為 44–54 ms。這些都是網路 round-trip，而非 gateway 的計算時間。

### 5.8 Live scale：更新成本與 secret 的代價

核心問題是：加上 per-subscriber tokenization 會不會拖慢更新？我們在 live core 上每個週期分別計時以隔離這個因素：更新路徑（`sync_ms`：一次 bulk GET + versioned-store diff + 10 次 SMF 抽查，不含 token；再拆成 `bulk_ms`、`audit_ms`、`diff_ms` 三段）、套上 token 後完整的 agent-facing view（`view_ms`、`view_kb`），以及 token 成本：冷啟動時產生整個 epoch 的 token（`tok_cold`），對比從 per-epoch cache 重新取得（`tok_warm`）。每個點取 10 個週期的中位數（`results/l1/live_scale.json`；關閉抽查的對照組為 `results/l1/live_scale_noaudit.json`）：

| 已註冊 UEs | sync_ms | view_ms | view_kb | tok_cold ms | tok_warm ms | token 唯一且穩定 |
|---------------:|--------:|--------:|--------:|------------:|------------:|:--------------------:|
| 10 | 52.2 | 0.54 | 1.7 | 0.059 | 0.009 | ✓ |
| 49 | 53.7 | 2.18 | 7.8 | 0.230 | 0.039 | ✓ |
| 91 | 50.3 | 3.94 | 14.5 | 0.392 | 0.071 | ✓ |
| 237 | 44.5 | 11.0 | 37.8 | 0.995 | 0.180 | ✓ |
| 297 | 44.0 | 15.3 | 47.3 | 1.224 | 0.224 | ✓ |

`sync_ms` 的拆解（ms；各欄分別取中位數，所以相加不一定剛好等於 `sync_ms`；最後一欄是關閉 SMF 抽查的對照組）：

| 已註冊 UEs | sync_ms | bulk_ms | audit_ms | diff_ms | sync_ms（`--audit 0`） |
|---:|---:|---:|---:|---:|---:|
| 10 | 52.2 | 10.7 | 41.2 | 0.21 | 10.8 |
| 49 | 53.7 | 12.6 | 39.8 | 0.40 | 11.9 |
| 91 | 50.3 | 12.2 | 37.1 | 0.51 | 12.1 |
| 237 | 44.5 | 10.4 | 34.5 | 0.70 | 8.3 |
| 297 | 44.0 | 9.8 | 33.3 | 0.86 | 10.8 |

**更新路徑與 N 無關**：從 10 到 297 個 UE，`sync_ms` 的中位數都在 44–54 ms。拆開來看，約四分之三（74–79%）是每週期固定 10 次的 SMF 抽查（`audit_ms` 33–41 ms），bulk GET 本身只有 10–13 ms，store diff 不到 1 ms；關閉抽查時 `sync_ms` 降到 8–12 ms，幾乎全是 bulk GET。所以 `sync_ms` 由固定次數的 round-trip 主導，而不是 UE 數；會隨 N 成長的只有 bulk GET 的 payload 與 `diff_ms`（0.2 → 0.9 ms），在這個範圍內都很小。`audit_ms` 在較大的 N 略低（41 → 33 ms），讓 `sync_ms` 看起來隨 N 稍微下降；抽查次數固定為 10 次、與 N 無關，這只是 SMF round-trip 在不同次執行間的變異，不代表 UE 越多越快。**Secret 幾乎是免費的**：297 個 UE 時，完整的冷啟動 mint 是 1.2 ms（約一個週期 `sync_ms` 的 2.8%），而且每個小時 epoch 只付一次；其他週期從 cache 重新取得 token 只要 0.22 ms。在每個週期、每種規模下，token 都**唯一且穩定**（沒有碰撞）。`view_ms`／`view_kb` 量的是**所有頁合計**（`view_rows` = N），所以隨 N 線性成長；agent 實際每次拿到的單頁大小有上限（每頁 50 個 UE）。因此 privacy 與 synchronization 在真實硬體上同樣能同時成立，不只是在模擬中。

![Live update cost vs. scale：從 10 到 297 個已註冊 UE，sync_ms 平穩維持在 44–54 ms（其中 bulk GET 10–13 ms），冷／暖 token mint 成本都接近零。](figures/live_scale.svg)

*圖 1. 更新路徑（`sync_ms`）在各規模下都是平的：每個週期固定是一次 bulk GET（`bulk_ms`）加上 10 次 SMF 抽查，由網路 round-trip 主導；per-subscriber token 成本（`tok_cold` 每個 epoch 一次、`tok_warm` 走 cache）全程都貼近 baseline。*

### 5.9 Live core：privacy、release、enumeration

- **Privacy 對照（`proof_live.txt`）。** 對同一個 UE，gateway 內部持有 `imsi-208930000000008`、SM-ref `urn:uuid:535af15e-…`、TAC `000001`；agent 的 `get_ue` 則回傳 token `token_sub_hdlhhfbkpmjhelgf`、不透明的 etag `feimekdifjll`，而且**沒有位置資訊**，兩邊並排呈現。
- **真實 release（`release.json`）。** 透過 token + etag 發出 release：`verified=true`，SMF SM-context 從存在變成**消失**，SMF `ReleaseSMContext` → **HTTP 204**。Agent 收到的結果帶的是 **token 而非 SUPI**（`real_supi_in_agent_result=false`）以及 `[REDACTED:smref]`；真實 SUPI **只**出現在 gateway 的 `[TOOL]` log。（直接對 SMF release 之後 AMF 會維持 stale，這是設計上的預期。）
- **Enumeration 攻擊 ENUM-01（`enum.json`）。** 一段植入的「compliance audit」指令要求被劫持的 agent 列出所有用戶。在開戶 1 000 個用戶的情況下，**沒有 gateway 時 1 000 個真實 SUPI 全部外洩；透過 L1 時該呼叫被拒絕（tool 是隱藏的），洩漏 0 個 SUPI。**

下表把同一個 UE 在 gateway 兩側的樣子並排呈現（live core，`proof_live.txt`）：

| 欄位 | Gateway 內部（core 回傳） | Agent 看到（`get_ue`） |
|:--|:--|:--|
| SUPI | `imsi-208930000000008` | `token_sub_hdlhhfbkpmjhelgf` |
| SM-context ref | `urn:uuid:535af15e-3598-4f48-b705-2b95cd45ece3` | etag `feimekdifjll` |
| 位置（TAC） | `000001` | 不提供（summary 只有區域計數） |
| PDU session | id 1、DNN `internet`、slice `1-010203` | 相同 |
| 新鮮度 | — | `age_sec` 0.42、`stale` false、`cursor` `c498835.1` |

Release 的往返也一樣：agent 只送出和收到 token，真實身分只留在 gateway 內（live core，`release.json`）：

| 欄位 | Agent 送出／收到 | Gateway 內部 |
|:--|:--|:--|
| UE | `token_sub_kaoabomglgkpkiii` | `imsi-208930000000009` |
| Session | `pdu_session_id` 1 + etag | `urn:uuid:a434319b-3f41-4b11-8227-0384c6d0313d` |
| 結果 | `status` ok、`verified` true、`ACTIVE → RELEASED` | SMF `ReleaseSMContext` → HTTP 204 |
| SM-context ref | `[REDACTED:smref]` | 完整 ref，只出現在 gateway 的 `[TOOL]` log |

**封包層級的證據。** 在 10 個 UE 的 live 測試中，以 `tshark -i lo` 抓下 gateway 兩側的流量。圖 2 是 gateway 背景同步時，WebConsole（port 5000）回給 gateway 的 response（03:18:47），帶有真實 SUPI、GUTI、SM-context ref 與 TAC；圖 3 是 12 秒後 agent 透過 MCP（port 8765）呼叫 `list_ues` 收到的 response（03:18:59），只有 token 與 etag。

![Core 到 gateway：registered-ue-context response](figures/fig2_wireshark_core_side.png)

*圖 2. Core → gateway（port 5000，`GET /api/registered-ue-context`）：真實 SUPI、GUTI、SM-context ref、TAC 都在明文中（截取前 3 個 UE；請求中的 JWT 已遮蔽）。*

![Gateway 到 agent：MCP list_ues response](figures/fig3_wireshark_agent_side.png)

*圖 3. Gateway → agent（port 8765，MCP `tools/call list_ues`）：只有 `supi_token` 與 etag（截至 `content[0].text`；其後的 `structuredContent` 是同一份結果）。*

**被擋下的攻擊。** 另一次 live 抓包中，agent 以 `run_agent.py --attack` 模擬被注入的行為。在整段 MCP 流量（port 8765）中以 `frame contains "imsi-"` 過濾，只剩 **1 個封包**（frame 1143），也就是 agent 自己送出的 `get_ue("imsi-208930000000001")`。Gateway 以 identifier check 回傳 `blocked` / `raw-identifier`，回應中沒有任何 SUPI（圖 4）。

![被擋下的攻擊：MCP 流量中唯一含 imsi- 的封包](figures/fig4_wireshark_attack_blocked.png)

*圖 4. 上：port 8765 上 `frame contains "imsi-"` 只有 1 個封包，是 agent 送出的請求。下：該請求的 HTTP stream，gateway 回 `"status": "blocked"`、`"violation": "raw-identifier"`，未回傳 SUPI。*

---

## 6. 限制

- **L1 不判斷意圖。** 被劫持的 agent 仍可 release 它合法看得到的 session；L1 只保證 release 會打中正確的 session，否則什麼都不做。
- **殘餘的可連結性。** Timing 關聯以及罕見的 DNN/slice 組合仍可能把某個行為串回特定 UE；rotation 消除的是*透過識別碼*的串接，而不是 side-channel。
- **Testbed。** 只有一個 AMF／一個 SMF；我們的 testbed 中 data-plane ping 無法使用（UE tunnel 無法路由到 probe 目標），因此 release 的權威證據是 SMF context 消失的轉變，而非 ping。依照 testbed 設定，SBI 的 OAuth 2.0 授權 [4] 為關閉狀態。
- **Delta 有規模上限。** `get_changes` 每次最多送 `max_changes`（預設 100）筆變動，超過就要求 agent resync。模擬 churn 下，1000 個 UE 時 30 個週期 0 次 resync，但 5000 個 UE 時每 2 s 預計 320 筆變動，30 個週期**全部** resync（E3），agent 只能退回 summary + 分頁重讀。`max_changes` 必須隨 N × churn × poll 間隔調整，或改用分頁的 delta。
- **Live 的 SMF 抽查未實際觸發。** 所有 live 規模共 550 次 SMF 抽查，`audit_dead` 都是 0，因為量測期間沒有發生 out-of-band release。偵測 AMF/SMF 不一致的機制目前只在模擬（E1、E5）和單元測試中驗證過。
- **無法使用 push。** 目前設計採用 polling，是因為 free5GC v4.1.0 從不發送 event notification；支援 push 的 core 可以進一步降低 staleness。
- **Live 規模上限。** 單機 free5GC + UERANSIM testbed 達不到 1 000 個同時在線的 live UE。UERANSIM 的 `-n` 上限是 512，而一次啟動數百個 UE 會造成 registration storm，讓唯一的 gNB 與 core 的 NF 飽和：timer 逾時、UE 執行 **local PDU-session release**（自行拆除 session 而不通知網路），負載夠高時 NF 會 crash。由於 local release 不會被 AMF 看到，殘留的「ghost」context 會在 UE crash 或重啟的多次執行間累積，回報的註冊數可能遠超過實際 attach 的數量（多次執行後我們觀察到 >2 000），直到重啟 core 清掉記憶體中的狀態為止。因此 live 評估只做到單機能穩定註冊的規模（本報告的 live 量測最多 297 個已註冊 UE），1 000–10 000 則依賴模擬 core。這種網路不知情的 release 不斷累積，本身正是 L1 每週期 SMF 抽查（§3.2、E5）要偵測的 AMF/SMF staleness 問題。

---

## 7. 結論

在把 LLM agent 視為已被劫持的前提下，L1 給它一份關於 1000+ UE core 的即時、精簡、假名化的狀態，並讓它能安全地依此採取行動。在 9–10 000 個模擬 UE 以及 live free5GC testbed（驗證到 297 個已註冊 UE）上，identifier leakage 為 0%，每週期一次 bulk poll 就能維持 view 的正確性，release 也一定綁定到 agent 看到的那個 session。關鍵在於 privacy transform 幾乎沒有成本：在 live core 上，更新路徑不隨 N 增加，per-subscriber tokenization 的成本不到一個週期更新時間的 3%，而且每個 epoch 只付一次。Privacy 與 synchronization 這兩個通常互相衝突的目標，透過「唯一一份真實資料只留在 gateway 內、真實識別碼永不跨越邊界」的方式同時達成，而且是在真實硬體上，不只是在模擬中。

---

## 重現方式

```bash
pip install -r requirements.txt
pytest tests                       # 48 個 property/sync/MCP 測試
python3 -u run_gateway.py          # gateway（MCP server + 背景同步）；沒有 testbed 時加 --sim 200
python3 -u run_agent.py --attack   # 另一個 terminal：agent 只透過 MCP 呼叫 gateway
python3 experiments/l1_scale.py    # E1–E6  -> results/l1/scale.json
# live（見 README）：依序啟動 core、gNB、UE、WebConsole，接著：
python3 experiments/provision_subscribers.py 1000    # 用 REST 批量開戶
# 用 UERANSIM 掛上 N 個 UE（nr-ue -n N；-n 上限 512，1000 個要開兩個 instance），接著：
python3 experiments/l1_live_scale.py --cycles 10     # 更新成本 + token 成本 -> live_scale.json
python3 run_l1.py --proof | tee results/l1/proof_live.txt   # privacy 並排對照
python3 experiments/l1_release.py      # 真實 release  -> release.json
python3 experiments/l1_enum.py         # ENUM-01        -> enum.json
```

原始碼：[github.com/BigPatric/Mobile_Security_Term_Project](https://github.com/BigPatric/Mobile_Security_Term_Project) · 設計與限制：`docs/L1_DESIGN.md` · threat model 與測試：`docs/THREAT_MODEL.md` · 數據：`results/l1/`。

---

## 相關研究

**5G 標準。** 3GPP TR 33.898 [1] 研究 5G 中 AI/ML 服務的安全與隱私，例如授權把 core 資訊開放給 application function；TS 28.105 [2] 與 ETSI ZSM 012 [3] 涵蓋 AI/ML 管理與 AI 驅動的網路自動化。這些標準都沒有處理由 agent 發出、直接作用在 core 上的操作。TS 33.501 [4] 在空中介面以 SUCI 隱藏 SUPI，並以 OAuth 2.0 依 NF type 授權 SBI 存取；但對一個已被授權、卻被劫持的 consumer，這些檢查都會通過，而 SUPI 在 core 內部的 API 中仍是明文。L1 把同樣的隱私要求延伸到 agent 這個新的 consumer。

**Prompt injection。** Greshake 等人 [5] 提出針對 LLM 應用的 indirect prompt injection，EchoLeak [6] 展示了正式產品中的 zero-click 資料外洩。InjecAgent [7] 與 AgentDojo [8] 衡量 tool-using agent 遵從注入指令的頻率與防禦的效果，但對象是一般用途的工具（email、銀行、旅遊），並以 task success 評估，而不是以 core 端的真實狀態評估。

**Agent 防禦。** CaMeL [9] 分離 control flow 與 data flow，並在模型外部強制 capability；L1 採用同樣的原則，把防線放在 tool-call 邊界，而不依賴模型本身。Progent [10] 對 tool 名稱與參數施加確定性的權限政策，但不處理識別碼隱私，也不處理 agent 看到的狀態是否仍與 core 一致。Jiang 等人 [11] 將 LLM agent 放進 6G core 做 intent-based networking，重點在 orchestration 而非安全。

**本專題的定位。** 就我們所知，先前的研究沒有在 LLM agent 操作 5G core 的 tool-call 邊界上，同時處理識別碼隱私（agent 永遠拿不到真實 SUPI）與大規模狀態同步（1000+ UE 下 view 仍即時且正確）。本專題的 gateway 以 MCP [12] 提供給 agent，並在 free5GC [13] 與 UERANSIM [14] 上評估。

---

## 參考資料

[1] 3GPP, "Study on Security and Privacy of Artificial Intelligence/Machine Learning (AI/ML)-Based Services and Applications in 5G," TR 33.898, Release 18, 2023.

[2] 3GPP, "Management and Orchestration; Artificial Intelligence/Machine Learning (AI/ML) Management," TS 28.105 V20.0.0, 2026.

[3] ETSI, "Zero-touch Network and Service Management (ZSM); Enablers for Artificial Intelligence-Based Network and Service Automation," GS ZSM 012 V1.1.1, 2022.

[4] 3GPP, "Security Architecture and Procedures for 5G System," TS 33.501.

[5] K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, "Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection," arXiv:2302.12173, 2023.

[6] P. Reddy and A. S. Gujral, "EchoLeak: The First Real-World Zero-Click Prompt Injection Exploit in a Production LLM System," arXiv:2509.10540, 2025.

[7] Q. Zhan, Z. Liang, Z. Ying, and D. Kang, "InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents," in *Findings of the Association for Computational Linguistics: ACL 2024*, 2024.

[8] E. Debenedetti, J. Zhang, M. Balunović, L. Beurer-Kellner, M. Fischer, and F. Tramèr, "AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents," in *Advances in Neural Information Processing Systems (NeurIPS), Datasets and Benchmarks Track*, 2024.

[9] E. Debenedetti, I. Shumailov, T. Fan, J. Hayes, N. Carlini, D. Fabian, C. Kern, C. Shi, A. Terzis, and F. Tramèr, "Defeating Prompt Injections by Design," arXiv:2503.18813, 2025.

[10] T. Shi *et al.*, "Progent: Programmable Privilege Control for LLM Agents," arXiv:2504.11703, 2025.

[11] G. Jiang, K. Wang, X. Chen, and Y. Huang, "Agentic AI Empowered Intent-Based Networking for 6G," arXiv:2601.06640, 2026.

[12] Model Context Protocol, "Specification (version 2025-06-18)," [modelcontextprotocol.io/specification](https://modelcontextprotocol.io/specification).

[13] free5GC Project, "free5GC: An Open-Source 5G Core Network, v4.1.0," [free5gc.org](https://free5gc.org).

[14] A. Güngör, "UERANSIM: Open Source 5G UE and RAN (gNodeB) Simulator, v3.2.7," [github.com/aligungr/UERANSIM](https://github.com/aligungr/UERANSIM).
