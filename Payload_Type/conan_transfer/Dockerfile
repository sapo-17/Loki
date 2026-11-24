# Laboratory-only offline derivative. The local `conan:latest` image was built
# and validated before this variant; it already contains MinGW, make, Python,
# and mythic-container==0.6.0. Do not pull a replacement image.
FROM conan:latest

USER root
RUN command -v x86_64-w64-mingw32-gcc >/dev/null \
    && command -v make >/dev/null \
    && python3 -c "import mythic_container"

WORKDIR /Mythic/
CMD ["python3", "main.py"]
