MAVEN = mvn

.PHONY: all capmap rommask clean
all: rommask

# Keep Maven outputs out of the pinned capmap-free checkout.
capmap:
	rm -rf target/capmap-free
	mkdir -p target/capmap-free
	cp -R capmap-free/* target/capmap-free/
	cd target/capmap-free && ${MAVEN} install -DskipTests

rommask: capmap
	rm -rf target
	${MAVEN} package assembly:single

clean:
	${MAVEN} clean
