# Category coverage (live)

Run of `search --category <id> --quick-check 0 --limit 30` for every subcategory, with a read-only GitHub token (never printed). Date: 2026-12-17.

Summary: 89 subcategories run; 88 with 3 or more candidates, 1 "few" (1-2), 0 with 0, 0 failed.

Column «match»: candidates (of the list) whose own name or description matched a query word, the rest matched only by keywords, topics or the README; the top three marked with `*` when they matched by name or description.

| group | subcategory | candidates | match | top 3 | sources | warnings | note |
|---|---|---|---|---|---|---|---|
| lang | lang.python | 28 | 28 | developing-genkit-python*; python-appservice-deploy*; python-executor* | aitmpl, mkt_google_skills, mkt_trailofbits_skills, skills_sh_sitemap, skillsllm |  |  |
| lang | lang.js-ts | 25 | 25 | javascript-typescript-jest*; typescript-pro*; typescript-advanced-types* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| lang | lang.go | 30 | 30 | golang-code-style*; golang-testing*; golang-error-handling* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| lang | lang.rust | 26 | 26 | migrate-to-rust*; rust-testing*; rust-patterns* | aitmpl, github, mkt_claude_plugins_community, mkt_google_skills, mkt_trailofbits_skills, skills_sh_sitemap, skillsllm |  |  |
| lang | lang.java-kotlin | 30 | 26 | java-spring-boot*; java-coding-standards*; java-springboot* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| lang | lang.csharp-dotnet | 30 | 24 | dotnet-backend-patterns*; dotnet-patterns*; csharp-testing* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| lang | lang.php | 23 | 23 | php-pro*; laravel-specialist*; laravel-security* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| lang | lang.swift | 23 | 23 | swift-ios-skills*; ShipSwift*; claude-code-ios-dev-guide* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| lang | lang.1c-bsl | 17 | 13 | claude-code-skills-1c*; mcp-1c*; 1c-mcp* | github, skillsllm |  |  |
| apps | apps.frontend-web | 20 | 18 | senior-frontend*; frontend-design*; design-taste-frontend* | aitmpl, github, mkt_google_skills, skills_sh_sitemap, skillsllm |  |  |
| apps | apps.backend-api | 30 | 30 | senior-backend*; clerk-backend-api*; nodejs-backend-patterns* | aitmpl, github, mkt_claude_plugins_community, skills_sh_sitemap, skillsllm |  |  |
| apps | apps.mobile | 19 | 19 | design-mobile-apps*; vercel-react-native-skills*; react-native-best-practices* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| apps | apps.games | 27 | 27 | game-development*; awesome-gamedev-agent-skills*; unity-csharp-scripting* | aitmpl, github, mkt_claude_plugins_community, mkt_hashgraph_awesome_ai_plugins, mkt_sickn33_agentic_awesome_skills, skills_sh_sitemap, skillsllm |  |  |
| apps | apps.bots | 16 | 16 | build-zoom-bot*; make-bot-ui*; telegram-bot-builder* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, mkt_sickn33_agentic_awesome_skills, skills_sh_sitemap |  |  |
| quality | quality.code-review | 30 | 30 | gerrit-code-review*; code-review*; code-review* | aitmpl, github, mkt_google_skills, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm | source_partial |  |
| quality | quality.testing | 30 | 30 | writing-unit-tests*; dart-add-unit-test*; dart-add-unit-test* | aitmpl, github, mkt_claude_plugins_community, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm | source_partial |  |
| quality | quality.debugging | 23 | 19 | bigquery-troubleshooting*; debug*; debug-zoom* | aitmpl, github, mkt_claude_plugins_community, mkt_google_skills, skills_sh_sitemap, skillsllm |  |  |
| quality | quality.refactoring | 30 | 30 | safe-refactor*; request-refactor-plan*; golang-refactoring* | aitmpl, github, mkt_claude_plugins_community, mkt_hashgraph_awesome_ai_plugins, mkt_sickn33_agentic_awesome_skills, skills_sh_sitemap, skillsllm |  |  |
| quality | quality.code-docs | 26 | 26 | code-documentation-code-explain*; coding-agent-docs-optimization*; docs-code-sample-standards* | aitmpl, github, mkt_claude_plugins_community, mkt_sickn33_agentic_awesome_skills, skills_sh_sitemap, skillsllm |  |  |
| devops | devops.git-releases | 30 | 28 | git-workflow-and-versioning*; git-workflow*; release-notes* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| devops | devops.ci-cd | 30 | 16 | python-appservice-deploy*; unity-build-pipeline*; ci-cd-security* | aitmpl, github, mkt_google_skills, skills_sh_sitemap |  |  |
| devops | devops.containers | 17 | 17 | azure-kubernetes*; kubernetes-specialist*; docker-expert* | aitmpl, mkt_sickn33_agentic_awesome_skills, skills_sh_sitemap, skillsllm |  |  |
| devops | devops.cloud | 24 | 20 | cloud-armor-crs-rule-upgrader*; cloud-build-basics*; cloud-databases-onboarding* | aitmpl, github, mkt_claude_plugins_community, mkt_google_skills, skills_sh_sitemap |  |  |
| devops | devops.monitoring | 30 | 25 | google-cloud-networking-observability*; bigquery-observability*; cloud-logging-configuration-basics* | aitmpl, github, mkt_google_skills, skills_sh_sitemap |  |  |
| devops | devops.servers | 4 | 2 | RAST*; pb-deploy*; claude-brewcode | aitmpl, github, skillsllm |  |  |
| data | data.databases-sql | 27 | 22 | cloud-sql-basics*; bigquery-migration-sql-translator*; cloud-databases-onboarding* | aitmpl, github, mkt_claude_plugins_community, mkt_google_skills, skills_sh_sitemap |  |  |
| data | data.analysis-charts | 30 | 30 | data-visualization*; exploratory-data-analysis*; data-analysis* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| data | data.ml | 30 | 30 | deep-learning-pytorch*; deep-learning*; deep-learning* | aitmpl, github, mkt_google_skills, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| data | data.engineering | 23 | 19 | senior-data-engineer*; enterprise-data-engineering-pipeline-ssis-pyspark*; retail-etl-pipeline-medallion* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| agent | agent.planning-workflow | 30 | 30 | google-cloud-solution-agentic-ai-data-science-workflow*; google-agents-cli-workflow*; lark-workflow-meeting-summary* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| agent | agent.memory-context | 30 | 29 | agent-memory-systems*; google-agents-cli-workflow*; claude-mem* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, mkt_sickn33_agentic_awesome_skills, mkt_wshobson_agents, skills_sh_sitemap, skillsllm |  |  |
| agent | agent.skill-building | 30 | 30 | skill-creator*; slack-gif-creator*; skill-creator* | aitmpl, github, mkt_sickn33_agentic_awesome_skills, skills_sh_sitemap, skillsllm |  |  |
| agent | agent.multi-agent | 30 | 25 | multi-agent-orchestration*; agent-orchestration-advisor*; team-agent-orchestration* | aitmpl, github, mkt_google_skills, mkt_sickn33_agentic_awesome_skills, skills_sh_sitemap, skillsllm |  |  |
| agent | agent.llm-apps | 29 | 29 | agent-platform-rag-engine-management*; google-cloud-solution-rag-enterprise-search-gke-sqldb*; prompt-engineering-patterns* | aitmpl, github, mkt_google_skills, skills_sh_sitemap, skillsllm |  |  |
| security | security.code-audit | 28 | 23 | vulnerability-scanner*; cloudflare-security-audit*; solana-vulnerability-scanner* | aitmpl, github, mkt_sickn33_agentic_awesome_skills, skills_sh_sitemap, skillsllm |  |  |
| security | security.pentest-ctf | 30 | 30 | penetration-testing-with-strix*; web-app-penetration-testing*; Claude-BugHunter* | aitmpl, github, mkt_sickn33_agentic_awesome_skills, skills_sh_sitemap, skillsllm |  |  |
| security | security.secrets-deps | 28 | 26 | ghost-scan-secrets*; secret-scanning*; audit-and-reduce-dependencies* | github, mkt_claude_plugins_community, mkt_trailofbits_skills, skills_sh_sitemap, skillsllm |  |  |
| office | office.excel | 30 | 29 | xlsx*; recipe-backup-sheet-as-csv*; excel-automation* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| office | office.word | 30 | 30 | docx*; docx*; docx-cli* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| office | office.slides | 28 | 20 | pptx*; frontend-slides*; recipe-create-presentation* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| office | office.pdf | 19 | 18 | pdf*; view-pdf*; pdf-extraction* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| office | office.notes-kb | 30 | 30 | obsidian-vault*; notion-api*; obsidian-markdown* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| video | video.shorts | 16 | 15 | tiktok-scraper*; tiktok-api*; tiktok-marketing* | github, skills_sh_sitemap, skillsllm |  |  |
| video | video.editing | 30 | 30 | ffmpeg-skill*; ffmpeg-skill*; ffmpeg-video-editor* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| video | video.generation-avatars | 13 | 12 | ai-video-generation*; ai-avatar-video*; ai-video-generation* | github, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap |  |  |
| video | video.animation-motion | 30 | 30 | hyperframes-animation*; motion-graphics*; review-animations* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| video | video.subtitles-transcription | 28 | 24 | native-subtitle-quote-image*; music-video-subtitle-generator*; whisper-transcription* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| video | video.promo-demo | 30 | 30 | argent-screen-recording*; promo-video*; synthetic-screen-recording* | github, mkt_claude_plugins_community, skills_sh_sitemap, skillsllm |  |  |
| design | design.image-generation | 30 | 30 | stable-diffusion-image-generation*; stable-diffusion-image-generation*; multimodal-stable-diffusion* | aitmpl, github, mkt_claude_plugins_community, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| design | design.ui-ux | 16 | 16 | ui-design*; bmad-agent-ux-designer*; ui-design-system* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| design | design.graphic | 30 | 30 | canvas-design*; canva-creator*; figma* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| design | design.3d-cad | 30 | 30 | blender-motion-state-inspection*; cad*; lab-hardware-cad* | github, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| audio | audio.voice-tts | 30 | 27 | text-to-speech*; speech-to-text*; text-to-speech* | aitmpl, github, mkt_claude_plugins_community, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| audio | audio.music | 22 | 17 | elevenlabs-music-generation*; music-composition*; skills* | aitmpl, github, mkt_google_skills, skills_sh_sitemap, skillsllm |  |  |
| audio | audio.podcasts | 26 | 24 | podcast-transcript-search*; tech-podcast-interview-prep*; tech-podcast-youtube-channel* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| writing | writing.copy-editing | 30 | 30 | copywriting*; copy-editing*; landing-page-copywriter* | aitmpl, github, mkt_claude_plugins_community, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| writing | writing.articles-blogs | 30 | 30 | article-writing*; technical-article-writer*; blog-writing-guide* | aitmpl, github, mkt_claude_plugins_community, skills_sh_sitemap, skillsllm |  |  |
| writing | writing.scripts | 30 | 30 | writing-scripts*; script-writer*; reels-script* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| writing | writing.translation | 30 | 27 | bigquery-migration-sql-translator*; dbt-sf-to-bq-translator*; flutter-setup-localization* | aitmpl, github, mkt_google_skills, skills_sh_sitemap, skillsllm |  |  |
| writing | writing.humanize | 26 | 21 | humanizer*; avoid-ai-writing*; humanizer* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| marketing | marketing.seo | 30 | 30 | seo-audit*; seo-audit*; programmatic-seo* | aitmpl, github, mkt_claude_plugins_community, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| marketing | marketing.ads | 30 | 30 | google-ads-api-mcp-setup*; google-ads-api-quickstart*; google-ads-api-account-diagnostics* | aitmpl, github, mkt_google_skills, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| marketing | marketing.social-smm | 30 | 30 | social-media-research-skills*; linkedin-skills*; social-content* | aitmpl, github, mkt_claude_plugins_community, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| marketing | marketing.email | 30 | 30 | extension-email-marketing*; email-marketing*; email-marketing-bible* | aitmpl, github, mkt_claude_plugins_community, skills_sh_sitemap, skillsllm |  |  |
| marketing | marketing.sales-crm | 16 | 12 | sales-enablement*; sales-funnel-blueprint*; sales-icp-definition* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| marketing | marketing.ecommerce | 24 | 23 | cross-border-ecommerce*; shopify-admin*; shopify-storefront-graphql* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| business | business.finance-investing | 30 | 26 | financial-statements*; wind-find-finance-skill*; financial-insights* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| business | business.trading | 19 | 19 | llm-trading-agent-security*; customs-trade-compliance*; trading-signal* | github, skills_sh_sitemap, skillsllm |  |  |
| business | business.accounting | 25 | 20 | google-ads-api-account-diagnostics*; account-research*; invoice-chase* | aitmpl, github, mkt_google_skills, skills_sh_sitemap |  |  |
| business | business.legal | 24 | 19 | legal-risk-assessment*; review-contract*; legal-response* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, mkt_trailofbits_skills, skills_sh_sitemap, skillsllm |  |  |
| business | business.hr | 30 | 22 | recruiting-pipeline*; resume-ats-optimizer*; sales-hiring* | aitmpl, github, skills_sh_sitemap |  |  |
| business | business.project-management | 30 | 30 | jira-integration*; obsidian-bases*; agile-product-owner* | aitmpl, mkt_alirezarezvani_claude_skills, mkt_claude_plugins_community, skills_sh_sitemap, skillsllm |  |  |
| business | business.customer-support | 30 | 30 | persona-customer-support*; to-tickets*; flight-ticket-search* | aitmpl, github, mkt_claude_plugins_community, mkt_google_skills, skills_sh_sitemap, skillsllm |  |  |
| science | science.papers-research | 30 | 25 | firecrawl-research-papers*; research-agent-skills*; arxiv-mcp-server* | aitmpl, github, mkt_claude_plugins_community, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| science | science.natural-sciences | 30 | 30 | scientific-agent-skills*; research-agent-skills*; physics-tuning* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, skills_sh_sitemap, skillsllm |  |  |
| science | science.math | 25 | 19 | math-olympiad*; caveman-stats*; blender-motion-state-inspection* | aitmpl, github, skills_sh_sitemap |  |  |
| science | science.tutoring | 30 | 30 | caveman-learn*; learn-taste*; dbs-learning* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| automation | automation.workflows | 30 | 30 | reddit-automation*; twitter-automation*; google-agents-cli-workflow* | aitmpl, github, mkt_claude_plugins_community, skills_sh_sitemap |  |  |
| automation | automation.browser-scraping | 30 | 30 | playwright-skill*; playwright-skill*; browser-automation* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, mkt_sickn33_agentic_awesome_skills, skills_sh_sitemap, skillsllm |  |  |
| automation | automation.mail-calendar-messengers | 30 | 19 | gws-gmail*; gws-gmail-send*; gws-gmail-triage* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |
| ru | ru.1c | 17 | 13 | claude-code-skills-1c*; mcp-1c*; 1c-mcp* | github, skillsllm |  |  |
| ru | ru.bitrix | 6 | 3 | bitrix-framework-skills*; bitrix24-skill*; 1c-ai-guide* | github |  |  |
| ru | ru.yandex | 15 | 8 | YaAll*; yandex-direct-manager*; openserp* | github, skillsllm |  |  |
| ru | ru.marketplaces | 24 | 4 | ru-marketplace-mcp*; wildberries-mcp-ru*; ptjourney-listing* | github, mkt_hashgraph_awesome_ai_plugins |  |  |
| ru | ru.vk | 2 | 1 | vk-mcp-ru*; awesome-openclaw-skills-CN | github |  | few |
| ru | ru.russian-language | 30 | 5 | humanizer-ru*; ru-text*; humanizer-ru* | github, mkt_claude_plugins_community, mkt_hashgraph_awesome_ai_plugins, skillsllm |  |  |
| personal | personal.productivity | 30 | 30 | planning-and-task-breakdown*; plan-task*; personal-productivity* | aitmpl, github, mkt_hashgraph_awesome_ai_plugins, mkt_sickn33_agentic_awesome_skills, skills_sh_sitemap, skillsllm |  |  |
| personal | personal.health-sport | 30 | 27 | customer-health-score*; network-interface-health*; health* | github, mkt_claude_plugins_community, skills_sh_sitemap, skillsllm |  |  |
| personal | personal.hobbies | 28 | 8 | creative-writing-craft*; creative-writing-muse*; game-development* | aitmpl, github, skills_sh_sitemap, skillsllm |  |  |

## Review for 1.0 (2026-12-17)

A first run on the 1.0 branch (before the fixes below) gave 3 or more candidates in all 89 subcategories, but some
lists were padded with unrelated finds: SkillsLLM's search takes any one word of a phrase (a music player and
downloaders for "linux server administration", every "api" repository for "vk api"), and GitHub's README match of
a short word is mostly something else ("BSL" is also the Business Source License; "1c" and "vk" turn up anywhere).
In `devops.servers` 28 of 30 candidates were such finds, in `ru.vk` 29 of 30.

The fixes: a SkillsLLM find is kept only when its own name or description holds the whole phrase, and a phrase of
one word of up to 3 letters counts on GitHub only in a repository's name, topics or description (tests:
tests/test_providers_extra.py, tests/test_providers_main.py). This run is after them. Lists got shorter where they
had been padded (`devops.servers` 30 -> 4, `lang.1c-bsl` and `ru.1c` 30 -> 17, all of them on topic,
`ru.yandex` 23 -> 15, `ru.bitrix` 9 -> 6). `ru.vk` is the one "few": two finds, and the list's last line offers
the hidden little-known ones (27 at the time of the check). `source_partial` in two rows: one source answered in
part that time; the lists are full.
