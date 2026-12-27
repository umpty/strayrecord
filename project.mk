LAB := strayrecord-lab

.PHONY: lab lab-image bench guards

lab-image: build
	rm -rf build/lab
	mkdir -p build/lab
	cp -R tests/lab dist build/lab
	uv export --quiet --no-dev --no-emit-project --output-file build/lab/requirements.txt
	docker build --quiet --tag $(LAB) --file tests/lab/Dockerfile build/lab

lab: lab-image
	docker run --rm --network none --cap-add NET_ADMIN --cpus 3 --memory 1g --pids-limit 256 $(LAB)

bench: lab-image
	docker run --rm --network none --cap-add NET_ADMIN --cpus 3 --memory 1g --pids-limit 256 $(LAB) bash /tests/lab/start.sh python -m tests.lab.bench

guards:
	uv run python -m tests.guards
