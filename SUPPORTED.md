# What Topgent recognises

Generated from `crates/topgent-collect/data` by `scripts/supported.py`. Do not edit by hand.

**Verified** names the platforms where a real install was run and Topgent identified it. **Model from** says where Topgent reads the model the agent is using; a dash means the family is identified but its model is not read.

## Agents (command line) (16)

| Name | Verified | Model from |
|---|---|---|
| Claude Code | macOS arm64 | session transcript, settings file, command line |
| Codex CLI | macOS arm64 | app marker, config file |
| Gemini CLI | Linux arm64 | settings file |
| Qwen Code | Linux arm64 | settings file |
| Kimi Code CLI | Linux arm64 | - |
| OpenHands | Linux arm64 | - |
| Aider | Linux arm64 | command line, config file |
| Goose | Linux arm64 | config file |
| Amp | Windows x86-64 | - |
| OpenCode | Linux arm64 | command line, settings file |
| Crush | not yet | - |
| GitHub Copilot CLI | not yet | - |
| Factory Droid CLI | not yet | - |
| Hermes Agent | Linux arm64 | config file |
| OpenClaw | Linux arm64 | settings file |
| Pi | Linux arm64 | settings file |

## Agents (editors and desktop apps) (10)

| Name | Verified | Model from |
|---|---|---|
| Claude Desktop | macOS arm64 | - |
| Cursor | not yet | - |
| Windsurf | not yet | - |
| GitHub Copilot Chat | macOS arm64 | - |
| OpenAI ChatGPT for VS Code | macOS arm64 | - |
| Cline | Linux arm64 | - |
| Roo Code | Linux arm64 | - |
| Continue | Linux arm64 | - |
| ZCode | Linux arm64 | app marker |
| ChatGPT | macOS arm64 | app marker |

## Local model runtimes (13)

| Name | Verified | Model from |
|---|---|---|
| Ollama | Linux arm64, Windows x86-64 | command line |
| LM Studio | not yet | - |
| Unsloth | macOS arm64 | command line |
| llama.cpp | macOS arm64 | command line |
| Atomic Chat | Linux arm64 | - |
| Jan | not yet | - |
| LocalAI | Linux arm64 | - |
| Lemonade | not yet | - |
| vLLM | Linux arm64 | command line |
| SGLang | Linux arm64 | command line |
| Open WebUI | Linux arm64 | - |
| KoboldCpp | not yet | command line |
| MLX LM | not yet | command line |

## Model makers (56)

A model name is attributed to its maker by its leading word, wherever it is served. `openrouter/qwen/qwen3-coder` and `qwen3-coder:30b` both belong to Alibaba.

| Maker | Model names starting with |
|---|---|
| 01-ai | `yi` |
| ai21 | `jamba` |
| aion-labs | `aion` |
| alibaba | `qwen`, `codeqwen`, `qwq` |
| allenai | `olmo`, `tulu` |
| amazon | `nova`, `ergo` |
| anthropic | `claude` |
| baai | `bge` |
| baidu | `ernie` |
| bigcode | `starcoder` |
| bytedance | `seed`, `doubao`, `ui-tars` |
| cognitivecomputations | `dolphin` |
| cohere | `command`, `aya`, `c4ai` |
| databricks | `dbrx` |
| deepseek | `deepseek` |
| google | `gemini`, `gemma`, `lyria`, `codegemma` |
| gryphe | `mythomax` |
| huggingface | `smollm` |
| ibm | `granite` |
| inclusionai | `ling`, `ring` |
| inference-net | `schematron` |
| lg | `exaone` |
| liquid | `lfm` |
| meta | `llama`, `muse`, `codellama`, `tinyllama` |
| microsoft | `phi`, `wizardlm`, `orca` |
| minimax | `minimax` |
| mistral | `mistral`, `codestral`, `devstral`, `ministral`, `magistral`, `mixtral`, `pixtral`, `voxtral` |
| mixedbread | `mxbai` |
| moonshot | `kimi` |
| morph | `morph-v` |
| nomic | `nomic-embed` |
| nousresearch | `hermes` |
| nvidia | `nemotron` |
| openai | `gpt`, `o1`, `o3`, `o4` |
| openeurollm | `prelude` |
| perceptron | `perceptron` |
| perplexity | `sonar` |
| prism-ml | `ternary-bonsai` |
| radixark | `daisyrose` |
| reka | `reka` |
| relace | `relace` |
| sakana | `fugu`, `sakana` |
| shanghai-ai-lab | `internlm` |
| snowflake | `snowflake-arctic` |
| stepfun | `step` |
| swiss-ai | `apertus` |
| tencent | `hunyuan`, `hy`, `hy3`, `hy4` |
| thedrummer | `cydonia`, `skyfall`, `unslopnemo` |
| thinkingmachines | `inkling` |
| tii | `falcon` |
| upstage | `solar` |
| utter-project | `eurollm` |
| writer | `palmyra` |
| xai | `grok` |
| xiaomi | `mimo` |
| zhipu | `glm` |

## Model routes

How a model is served, when the model string or the agent says so. A route that cannot be told is left out.

- **Gateway** (19): azure, bedrock, cerebras, cloudflare, deepinfra, fireworks, github-copilot, groq, huggingface, hyperbolic, litellm, nebius, novita, openrouter, replicate, sambanova, together, vercel, vertex.
- **Local**: jan, llama-cpp, lm-studio, local-ai, ollama, sglang, vllm, an Ollama `name:tag`, or any local runtime above.
- **Direct**, a maker's own agent using that maker's model: alibaba (Qwen Code); anthropic (Claude Code, Claude Desktop); google (Gemini CLI); moonshot (Kimi Code CLI); openai (Codex CLI, ChatGPT, OpenAI ChatGPT for VS Code).
