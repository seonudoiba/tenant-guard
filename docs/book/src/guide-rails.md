# Rails

## Connection

```yaml
# config/database.yml
production:
  adapter: mysql2        # or trilogy
  host: 127.0.0.1
  port: 3307
  database: app
  username: app
  password: <%= ENV["DB_PASSWORD"] %>
  # Rails' own connection setup (SET NAMES, sql_mode, @@SESSION variables)
  # runs unbound; the proxy lets it through.
```

## Binding

Bind the connection the request holds, in an `around_action` or a Rack
middleware after authentication:

```ruby
# app/controllers/application_controller.rb
class ApplicationController < ActionController::Base
  around_action :bind_tenant

  private

  def bind_tenant
    if (user = current_user)
      token = TenantToken.sign(user.tenant_id.to_s, Rails.application.credentials.tenant_guard_key, ttl: 300, actor: "user:#{user.id}")
      conn = ActiveRecord::Base.lease_connection   # Rails 7.2+; use .connection before 7.2
      conn.execute("SET @__tenant = #{conn.quote(token)}")
    end
    yield
  end
end
```

`TenantToken.sign` is the Ruby signer from
[Token format](token-format.md#signers). From Rails 7.2, a connection is leased to
the request on first use and returned at its end. `lease_connection` binds the
leased connection, so the request's queries all run on it.

Rails turns prepared statements off for mysql2. If you turn them on, they work
through the proxy.

`current_user` usually loads the user before a tenant is bound. Look users up in
a `*:ro` session (a second database config with a login pinned to `*:ro`), or
keep `users` global.

## Active Job / Sidekiq

Bind in an `around_perform` callback on a base job class, with the tenant ID as
a job argument. Workers reuse connections between jobs, so every job binds.

## Migrations

Add a `migrations` entry to `database.yml` with a login pinned to `*`, and run
`bin/rails db:migrate` with `DATABASE_URL` set to it. Or run migrations
straight against the database.
