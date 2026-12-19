PYTHON ?= python3

.PHONY: up-vuln up-hardened ensure-htpasswd bootstrap audit-before audit-after attacks-before attacks-after compare benchmark dashboard test pdf clean

ensure-htpasswd:
	@if [ ! -s infra/registry/auth/htpasswd ]; then \
		mkdir -p infra/registry/auth; \
		docker run --rm --entrypoint htpasswd httpd:2-alpine -Bbn ci-deployer "HardenedReg#2026" > infra/registry/auth/htpasswd; \
	fi

up-vuln:
	docker compose --profile hardened down --remove-orphans 2>/dev/null || true
	docker compose --profile vulnerable up -d --build
	@echo "[*] Waiting for Jenkins & Flask app (vulnerable)..."
	@ready=0; for i in $$(seq 1 90); do if curl -fsS http://localhost:8085/login >/dev/null 2>&1 && curl -fsS http://localhost:5001/health >/dev/null 2>&1; then ready=1; break; fi; sleep 1; done; \
		if [ "$$ready" -ne 1 ]; then echo "[!] Vulnerable stack (Jenkins/Flask) did not start in time" >&2; exit 1; fi
	@echo "[+] Vulnerable stack is UP (Gitea :3030, Jenkins :8085, Registry :5050, App :5001)"

up-hardened: ensure-htpasswd
	docker compose --profile vulnerable down --remove-orphans 2>/dev/null || true
	docker compose --profile hardened up -d --build
	@echo "[*] Waiting for Jenkins (hardened) RBAC & Flask app..."
	@ready=0; for i in $$(seq 1 90); do \
		code=$$(curl -s -o /dev/null -w '%{http_code}' -u "dev-user:Dev#LeastPriv!2026" http://localhost:8085/scriptText 2>/dev/null || true); \
		if [ "$$code" = "403" ] && curl -fsS http://localhost:5001/health >/dev/null 2>&1; then ready=1; break; fi; \
		sleep 1; \
	done; \
	if [ "$$ready" -ne 1 ]; then echo "[!] Hardened stack (Jenkins RBAC / Flask) did not become ready in time" >&2; exit 1; fi
	@echo "[+] Hardened stack is UP (Gitea :3030, Jenkins :8085, Registry :5050, App :5001)"

benchmark:
	bash scripts/benchmark_images.sh

bootstrap: ensure-htpasswd
	bash scripts/bootstrap.sh

audit-before:
	bash scripts/audit.sh before

audit-after:
	bash scripts/audit.sh after

attacks-before:
	bash scripts/checks/run_checks.sh before

attacks-after:
	bash scripts/checks/run_checks.sh after

compare:
	$(PYTHON) -B scripts/compare.py

dashboard:
	$(PYTHON) -B dashboard/server.py

demo-mcp:
	$(PYTHON) -B scripts/mcp_demo_presenter.py

test:
	$(PYTHON) -B -m unittest discover -s tests -v

pdf:
	cd report && pdflatex -interaction=nonstopmode rapport.tex && pdflatex -interaction=nonstopmode rapport.tex
	cd slides && pdflatex -interaction=nonstopmode presentation.tex && pdflatex -interaction=nonstopmode presentation.tex

clean:
	docker compose --profile vulnerable --profile hardened down -v --remove-orphans
