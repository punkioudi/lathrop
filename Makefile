SKILLS  := system-catalog vuln-list
DESTDIR := $(HOME)/.agents/skills
PY      := python3

.PHONY: help install uninstall test lint py-syntax sh-lint data-leak-check clean

help:
	@echo "make install            symlink the skills into $(DESTDIR)"
	@echo "make uninstall          remove those symlinks"
	@echo "make test               offline smoke test (no root, no network)"
	@echo "make lint               python syntax + shellcheck + no-machine-data check"
	@echo "make data-leak-check    fail if any machine inventory file is tracked"

install:
	@mkdir -p $(DESTDIR)
	@for s in $(SKILLS); do \
		rm -rf "$(DESTDIR)/$$s"; \
		ln -s "$(CURDIR)/$$s" "$(DESTDIR)/$$s"; \
		echo "linked $$s -> $(DESTDIR)/$$s"; \
	done
	@echo "Restart pi (or start a new session) to pick up the skills."

uninstall:
	@for s in $(SKILLS); do \
		[ -L "$(DESTDIR)/$$s" ] && rm "$(DESTDIR)/$$s" && echo "removed $(DESTDIR)/$$s" || true; \
	done

test:
	./tests/smoke.sh

py-syntax:
	@find $(SKILLS) tests -name '*.py' -exec $(PY) -m py_compile {} +
	@find $(SKILLS) tests -name '*.py' -exec sh -c 'head -1 "$$1" | grep -q "^#!" && test -x "$$1" || { echo "not executable: $$1"; exit 1; }' _ {} \;
	@echo "ok   python compiles, shebang scripts are executable"

# find, not a glob: a skill with no .sh files must not pass a literal '*'
sh-lint:
	@if ! command -v shellcheck >/dev/null; then \
		echo "skip shellcheck (not installed)"; \
	else \
		files=$$(find $(SKILLS) -type f -name '*.sh' | sort); \
		if [ -z "$$files" ]; then \
			echo "skip shellcheck (no shell scripts)"; \
		else \
			echo "$$files" | xargs shellcheck -S warning && echo "ok   shellcheck clean"; \
		fi; \
	fi

# Everything under data/ describes one real machine. It must never be tracked.
data-leak-check:
	@tracked=$$(git ls-files | grep -E '(^|/)data/[^.$$]|^data/' || true); \
	if [ -n "$$tracked" ]; then \
		echo "refusing: machine inventory is tracked by git:"; echo "$$tracked"; exit 1; \
	fi; \
	echo "ok   no inventory, catalog, cache or advisory files tracked"

lint: py-syntax sh-lint data-leak-check

clean:
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
	find . -name '*.pyc' -delete
