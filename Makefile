PYTHON ?= python3

.PHONY: test bundle install-user check

test:
	$(PYTHON) -B -W error -m unittest discover -v

bundle:
	$(PYTHON) -I contrib/bundle.py

install-user: bundle
	install -Dm755 build/noqed "$(HOME)/.local/bin/noqed"
	install -Dm644 contrib/noqed.service "$(HOME)/.config/systemd/user/noqed.service"

check: test bundle
	./noqed scan --json > /dev/null
	build/noqed scan --json > /dev/null
