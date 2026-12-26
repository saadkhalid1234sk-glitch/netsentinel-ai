<img src="public/brand/logo.svg" alt="NetSentinel AI, a product of Shaden" height="90">

# NetSentinel AI

An AI-based network intrusion detection and prevention system. It scores network connections, blocks attackers, and uses an agent to investigate each alert.

**Live demo:** https://netsentinel-ai-kohl.vercel.app

![Live monitor](docs/screenshots/monitor.jpg)

## Protect a real website

Open **Protect a site**, add a website you own or manage, and connect its login. Real attempts appear live, and attackers are blocked.

![Live protection, shown with test traffic](docs/screenshots/protect.jpg)

| Attack | When it triggers | What happens in Protect mode |
|---|---|---|
| Password guessing | 5 wrong passwords in 10 minutes on one account | That visitor is locked out of that account for 15 minutes |
| Many wrong passwords | 20 from one source in 10 minutes | Source blocked for 1 hour |
| Many accounts, one source | 5 accounts and 8 failures | Source blocked for 24 hours |
| One account, many sources | 5 sources and 10 failures | Alert only, so the real owner is not locked out |
| Request flood | Over 120 requests a minute (600 through the proxy) | Source blocked for 5 minutes |
| Looking for weak points | 3 requests for files such as `.env` | Source blocked for 24 hours |
| Attack tools | Names such as sqlmap or nikto | Source blocked for 24 hours |

These are behaviour rules. The trained model below scores network connections, not logins.

**Connect it** with `public/sdk/netsentinel.mjs` (Node.js), `public/sdk/netsentinel.php.txt` (PHP), two HTTP calls (any language), or no code change at all:

```bash
node guard/proxy.js --target http://localhost:8080 --login /login --field email
```

The proxy runs on the owner's own server and keeps all data there. Put HTTPS in front of it with a server such as Caddy or nginx, and then add `--trust-proxy`. If a failed login still answers with status 200, add `--fail-text "Wrong password"`.

**Privacy.** Passwords are never sent, and the API refuses them. Usernames are stored masked. New sites start in watch mode. Blocking needs proof that the owner agreed.

**Storage.** The cloud version needs an Upstash Redis database, added from the Vercel dashboard. The self-hosted version saves to a local file.

## What it does

- **Detects.** A random forest scores each connection and names the family: DoS, Probe, R2L or U2R. Suspicious traffic that fits no family is marked Unknown.
- **Gives a second opinion.** An autoencoder, a neural network trained only on normal traffic, says how unusual the connection is.
- **Prevents.** A policy blocks external attackers, escalates internal hosts to a person, and exports iptables or nftables rules.
- **Investigates.** An agent works through four tools, decides on an action, and writes an incident report with MITRE ATT&CK references.
- **Explains.** Each alert shows which features raised the score.
- **Teaches.** Animated pages show how each attack family works and what the system does, step by step.

![How each attack works](docs/screenshots/attacks.jpg)

![Architecture](docs/figures/architecture.png)

## Results on KDDTest+

22,544 connections kept out of training, including 17 attack types the model never saw. Every threshold allows at most 3% false alarms on validation data.

| Model | Accuracy | Recall | F1 | False alarms | New attack types found | Recall at the usual 50% cut-off |
|---|---|---|---|---|---|---|
| Logistic Regression | 78.6% | 68.7% | 78.5% | 8.3% | 45.8% | 64.1% |
| Decision Tree | 80.1% | 67.1% | 79.3% | 2.8% | 34.9% | 67.1% |
| Gradient Boosting | 85.2% | 81.6% | 86.3% | 10.0% | 70.8% | 68.6% |
| Deep Neural Network | 80.9% | 73.5% | 81.4% | 9.2% | 41.1% | 64.4% |
| Autoencoder | 85.6% | 80.9% | 86.5% | 8.2% | 76.2% | – |
| **Random Forest** (deployed) | 92.7% | 96.2% | 93.7% | 11.9% | 93.2% | 63.1% |

**The threshold matters as much as the model.** The same forest finds 63.1% of attacks at a 50% cut-off and 96.2% after calibration. The cost is more false alarms: 11.9% instead of 2.6%.

**How the model was chosen.** The first version combined a neural network with the autoencoder. A comparison at equal false-alarm budgets on the test set showed that a forest did better. To avoid choosing on the test set, `ml/select_model.py` hides whole attack types inside the training data and measures how many each detector finds. The forest won there too (91.2%, next best single model 67.8%). Test scores had been seen before this choice, so treat them as slightly optimistic.

## Run it

```bash
npm start            # http://localhost:3000, Node 20 or newer, nothing to install
npm test             # engine, policy, agent, API and protection tests
./tests/integration.sh          # attacks real Express, PHP and proxied logins
python tests/protect_e2e.py     # browser test of the live protection
python tests/e2e.py  # browser test, needs: pip install playwright
```

Retrain the models:

```bash
pip install -r ml/requirements.txt
python ml/fetch_data.py
python ml/select_model.py   # optional, about 5 minutes
python ml/train.py
```

## API

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | Model version and agent mode |
| `POST /api/predict` | Score 1 to 500 records: `{"records": [{...}]}` |
| `POST /api/agent` | Investigate one alert: `{"source": "203.0.113.7", "record": {...}, "history": []}` |

## Optional: let a language model run the agent

By default the agent follows built-in rules, so no key is needed. To let a language model choose the steps, set these environment variables for any OpenAI-compatible provider:

`LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL`

The code still forbids blocking internal hosts, whatever the model says, and falls back to the rules if the provider fails. This mode is tested against a mock provider only. The endpoint is public, so add rate limiting before using a paid key.

## Structure

```
ml/        training pipeline (Python, scikit-learn)
guard/     login protection, storage, ownership check and proxy
public/    web app, detection engine and exported model
api/       serverless functions
tests/     unit, API, scikit-learn parity and browser tests
docs/      figures and screenshots
```

## Limits

- The Replay page shows recorded data with simulated IP addresses. The Protect page works on real visitors.
- It protects logins and web requests. It does not capture network packets.
- NSL-KDD is based on 1998 traffic. Real use needs training on newer data.
- About 12 in 100 normal connections raise a false alarm.
- `snmpgetattack` is almost entirely missed (4% found).

## Team

Saad Khalid, Saif Ali and Eman Khurram. Sindh Madressatul Islam University, Karachi.

<img src="public/brand/shaden.png" alt="Shaden, AI and Data Science Solutions" height="60"> &nbsp; <img src="public/brand/smiu.png" alt="Sindh Madressatul Islam University" height="70">

## Dataset

NSL-KDD: M. Tavallaee, E. Bagheri, W. Lu, A. Ghorbani, "A Detailed Analysis of the KDD CUP 99 Data Set", IEEE CISDA, 2009.
