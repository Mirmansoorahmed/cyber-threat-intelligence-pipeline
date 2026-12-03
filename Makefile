.PHONY: install install-pdf demo test clean
install:
	python3 -m pip install -e ".[test]"
install-pdf:
	python3 -m pip install -e ".[test,pdf]"
demo:
	cti demo
test:
	python3 -m pytest -q
clean:
	rm -rf work
