FROM debian:12
ENV DEBIAN_FRONTEND=noninteractive

# Everything install.sh expects to apt-get, pre-installed so the test
# exercises config/deploy rather than package downloads. php-cli added
# purely for `php -l` linting in the assertion suite.
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
      bash coreutils ca-certificates curl \
      apache2 libapache2-mod-php php-cli \
      iptables iproute2 socat sudo cron at \
      python3 procps gawk conntrack \
    && rm -rf /var/lib/apt/lists/*

COPY . /pkg
WORKDIR /pkg

CMD ["bash", "tests/test-inside.sh"]
