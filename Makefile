ROM ?= demo.ch8

.PHONY: all demo test clean

all: disasm.bf

disasm.bf: gen.py bfgen.py
	python3 gen.py disasm.bf

demo: disasm.bf
	python3 run.py $(ROM)

test: disasm.bf
	python3 test.py 1792 1
	python3 test.py 1792 2
	python3 test.py 1792 3
	python3 run.py $(ROM) | diff - demo.lst

clean:
	rm -f interp
	rm -rf __pycache__
