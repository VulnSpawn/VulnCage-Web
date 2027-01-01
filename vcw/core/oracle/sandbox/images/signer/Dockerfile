# Template X: the execution signer, a static amd64 binary. The image only
# carries the built file; the verifier copies it out, patches the key in, and installs it.
FROM alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc AS build
RUN apk add --no-cache gcc musl-dev
COPY signer.c /src/signer.c
RUN gcc -static -Os -s -Wall -Werror -o /signer /src/signer.c

FROM scratch
COPY --from=build /signer /signer
