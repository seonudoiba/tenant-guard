FROM ruby:3.3
RUN apt-get update -qq && apt-get install -qq -y --no-install-recommends default-libmysqlclient-dev >/dev/null \
 && gem install -q --no-document mysql2 -v '~> 0.5' && rm -rf /var/lib/apt/lists/*
COPY ruby-mysql2/check.rb /t/
CMD ["ruby", "/t/check.rb"]
