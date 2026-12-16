.PHONY: up-vuln up-hardened bootstrap audit-before audit-after attacks-before attacks-after compare pdf clean

up-vuln:
	docker compose --profile hardened down --remove-orphans 2>/dev/null || true
	docker compose --profile vulnerable up -d --build
	@echo "[*] Waiting for Jenkins (vulnerable)..."
	@for i in $$(seq 1 40); do curl -fsS http://localhost:8085/login >/dev/null 2>&1 && break; sleep 3; done
	@echo "[+] Vulnerable stack is UP (Gitea :3030, Jenkins :8085, Registry :5050)"

up-hardened:
	docker compose --profile vulnerable down --remove-orphans 2>/dev/null || true
	docker compose --profile hardened up -d --build
	@echo "[*] Waiting for Jenkins (hardened)..."
	@for i in $$(seq 1 40); do curl -fsS http://localhost:8085/login >/dev/null 2>&1 && break; sleep 3; done
	@echo "[+] Hardened stack is UP (Gitea :3030, Jenkins :8085, Registry :5050)"

bootstrap:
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
	python3 -B scripts/compare.py

pdf:
	cd report && pdflatex -interaction=nonstopmode rapport.tex && pdflatex -interaction=nonstopmode rapport.tex
	cd slides && pdflatex -interaction=nonstopmode presentation.tex && pdflatex -interaction=nonstopmode presentation.tex

clean:
	docker compose --profile vulnerable --profile hardened down -v --remove-orphans
