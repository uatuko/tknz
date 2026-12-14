# tknz 🎟️

Authentication for humans and bots.

## Running locally

### KMS

```sh
# create an ec private key to use with local kms
mkdir .tmp
openssl ecparam -name prime256v1 -genkey -noout -out .tmp/key.pem
```

```sh
# convert private key to a jwk (to use when adding jwks to the db)
go run ./cmd/mkjwks -keys .tmp/key.pem \
  | jq -c '.[0] + {kid: "local", use: "sig", key_ops: ["sign", "verify"]}'
```

```json
// e.g.
{
  "alg": "ES256",
  "kty": "EC",
  "crv": "P-256",
  "x": "…",
  "y": "…",
  "kid": "local",
  "use": "sig",
  "key_ops": ["sign", "verify"]
}
```

### DB

```sh
# create postgres user and database
echo "create user tknz; create database tknz owner tknz;" | psql

# db schema
psql --username=tknz --dbname=tknz < db/schema.sql
```

```sql
-- create 'sys' space
insert into spaces (id, slug, attrs) values ('sys', 'sys', '{}');

update spaces
set
  attrs = jsonb_set(attrs, '{_rev}',
  to_jsonb(extract(epoch from clock_timestamp())::integer))
where id = 'sys';


-- add jwk (replace <jwk> with json from private key)
insert into jwks (id, space_id, attrs, params) values (
  'local',
  'sys',
  '{}',
  '<jwk>'
);
```

### Klara (mail server)

Some user journeys (e.g. passkey sign-up) require sending emails using a server that implements `klara.v1.Mail/Send`
gRPC endpoint. To avoid having to setup a full [`klara`](https://github.com/uatuko/klara) cluster for local testing, use the mock implementation.

```sh
make run:mockmail
```

This starts a mock `klara.v1.Mail/Send` server on `localhost:50151`, saves received emails as `.eml` files in `.tmp/mockmail`, and serves a web UI at `http://localhost:50151`.

### Run

```sh
PGDATABASE=tknz PGUSER=tknz make run
```

### Smoke test

```sh
curl --http2 http://localhost:8080/oidc/.well-known/jwks.json

# e.g. {"keys":[{"alg":"ES256","kid":"local","kty":"EC","use":"sig","crv":"P-256","x":"…","y":"…"}]}
```
