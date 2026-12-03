.PHONY: install demo test clean
install:
	python3 -m pip install -e ".[test]"
demo:
	cti demo
test:
	python3 -m pytest -q
clean:
	rm -rf work
