PYTHON ?= python3

.PHONY: test bundle install-user check

test:
	$(PYTHON) -B -W error -m unittest discover -v

bundle:
	$(PYTHON) -I contrib/bundle.py

install-user: bundle
	install -Dm755 build/security-guardian "$(HOME)/.local/bin/security-guardian"
	install -Dm644 contrib/security-guardian.service "$(HOME)/.config/systemd/user/security-guardian.service"

check: test bundle
	./security-guardian --help > /dev/null
	./security-guardian scan --json > /dev/null
	build/security-guardian scan --json > /dev/null
