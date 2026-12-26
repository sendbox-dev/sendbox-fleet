# Agent Substrate

[Agent Substrate](https://github.com/agent-substrate/substrate) runs agents on
Kubernetes as *actors* in gVisor sandboxes or Cloud Hypervisor microVMs.
`sendbox-fleet-substrate` is an optional adapter that puts those actors under
fleet governance: Substrate's egress gateway asks it about every HTTP request
an actor makes, and the fleet allows or denies the ones to model providers.

It is off unless you deploy it. The fleet server does not change, and SendBox
hosts (Apple, Kata, and Hyperlight) work as before.

> [!WARNING]
> The gateway hook is experimental in Substrate v1.1.0, the version this
> adapter was written against. The adapter is tested against a real fleet and
> a simulated gateway, not yet on a live Substrate cluster.

## How it works

```mermaid
flowchart LR
    actor["Actor<br/>(gVisor or microVM)"] -- "HTTPS" --> gateway
    subgraph zone["Gateway trust zone"]
        gateway["atenet-egress<br/>(identity, EgressPolicy,<br/>injects credentials)"]
        adapter["sendbox-fleet-substrate"]
    end
    gateway -- "ext_proc over mTLS" --> adapter
    adapter -- "admit / grant / authorize" --> fleet["sendbox-fleet"]
    gateway -- "allowed requests" --> provider["Model provider API"]
```

For each request, after Substrate authenticated the actor and applied its own
`EgressPolicy`, the adapter:

1. reads the actor's atespace and name from the identity the gateway verified,
   and refuses atespaces that are not configured;
2. fetches the atespace's profile (again every 30 seconds) and verifies it
   against the operator's signers itself, so the fleet cannot substitute one;
3. admits one governed session per actor, as the adapter's worker principal;
4. sends requests to a brokered provider (`api.anthropic.com`,
   `api.openai.com`) to `POST /v1/authorize` with the actor's grant;
5. checks any other host and port against the profile's `ceiling.network`
   domains and ports and `denials.domains`.

The adapter can only refuse. It never changes a request, and it cannot permit
one that Substrate refused. Unknown actors, invalid requests, an unreachable
fleet, and answers slower than 1.5 seconds are refusals: `403` for a policy
decision, `503` when a retry may help. The body names the reason, for example
`path_not_granted`.

Publishing a new revision, revoking a grant, and removing the worker's role
work as they do for SendBox hosts. A revoked grant closes that service to the
actor until the grant would have expired. To stop an actor for good, change
its Substrate policy or the profile.

## Credentials

Substrate injects provider credentials *before* it calls the adapter. The
adapter therefore receives them, although it reads only the method, scheme,
host, and path, and never logs, stores, or forwards anything else. Run it next
to the gateway, with the same care, and never in the fleet's process or
namespace. The fleet still never sees a credential.

The profile's `secret` names are not used: which credential is injected is
configured in Substrate.

## What it does not enforce

- **The sandbox.** Substrate does not tell the adapter an actor's sandbox
  class. `runtimes` is your statement of what the atespace's worker pools use;
  the adapter refuses the atespace unless the profile permits all of them.
- **TLS passthrough.** Substrate calls the hook only for traffic it can read.
  Do not allow passthrough to provider hosts in `EgressPolicy`.
- **Everything but egress.** `ceiling.commands`, `images`, `mcp`, `resources`,
  `packages`, and `github`, IP networks (`allowed_networks`,
  `denials.networks`), and stream limits (sizes, durations, concurrency) are
  not checked.
- **Exceptions.** Sessions are admitted without any, so every denial applies.
- **Outcomes.** The adapter sees requests, not responses, and reports no
  `request.outcome` events. Open streams are not cut when a grant is revoked.

The audit log names the adapter's worker principal. Its `session admitted` log
line maps each session to an actor, so ship the adapter's logs too.

## Set up

1. Publish a profile that permits the runtimes:

   ```yaml
   ceiling:
     runtimes: [substrate-gvisor, substrate-microvm]
   ```

2. Create the adapter's principal, give it `member` in each project, and store
   its token in a Secret. Tokens last at most 90 days, and the adapter reads
   the file on every call, so replacing the Secret is enough to rotate it.

   ```sh
   sendbox-fleet admin principal add worker:substrate-egress --kind worker
   sendbox-fleet admin token issue worker:substrate-egress
   ```

3. Build the image and deploy it with the configuration below:

   ```sh
   docker build --no-cache --target substrate -t sendbox-fleet-substrate .
   ```

4. Check it before sending traffic to it. This verifies the files, the token,
   and every atespace's profile, and exits non-zero on a problem:

   ```sh
   sendbox-fleet-substrate --config /etc/sendbox/substrate.yaml --check
   ```

5. Point Substrate at the Service when you install or update it:

   ```sh
   --experimental-additional-egress-extproc-service sendbox-governance/sendbox-fleet-substrate:9443
   ```

   From then on the gateway refuses the traffic it can read whenever the
   adapter is down.

Every brokered request is one fleet call, all by one principal. Raise the
fleet's `FLEET_RATE_LIMIT_PER_MINUTE` (1200 by default) to match. Each replica
keeps its own sessions, so an actor served by two replicas has two grants to
revoke; run one replica unless you need more.

## Configuration

```yaml
format: sendbox.fleet-substrate
version: 1
listen: 0.0.0.0:9443
tls:
  # One PEM file may hold both. All files are read again every 30 seconds.
  certificate: /run/servicedns/credential-bundle.pem
  private_key: /run/servicedns/credential-bundle.pem
  client_ca: /run/podidentity/trust-bundle.pem
  # The only client that may connect.
  client_spiffe_id: spiffe://cluster.local/ns/ate-system/sa/atenet-egress
fleet:
  url: https://fleet.example.com
  authority: fleet.example.com        # FLEET_AUTHORITY_ID
  token_file: /run/fleet/token
  trust:                              # same as FLEET_PROFILE_TRUST
    threshold: 1
    signers: []                       # identities from `sendbox governance`
atespaces:
  team-a:
    project: github:example/service
    profile: acme
    minimum_revision: 3               # refuse a fleet that serves an older one
    runtimes: [substrate-gvisor]
    services: [anthropic]             # brokered services; may be empty
limits:                               # optional, defaults shown
  profile_refresh_seconds: 30
  session_idle_seconds: 900
  max_actors: 10000
```

Logs are JSON lines on stdout; `FLEET_LOG_LEVEL` sets the filter. For a fleet
certificate from a private authority, set `SSL_CERT_FILE` to its CA bundle.

## Kubernetes

Substrate's certificate controller issues both certificates. The Service name
must match the one given to Substrate, because the gateway verifies it.

```yaml
apiVersion: v1
kind: Service
metadata:
  name: sendbox-fleet-substrate
  namespace: sendbox-governance
spec:
  selector: { app: sendbox-fleet-substrate }
  ports: [{ port: 9443, targetPort: 9443 }]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sendbox-fleet-substrate
  namespace: sendbox-governance
spec:
  replicas: 1
  selector: { matchLabels: { app: sendbox-fleet-substrate } }
  template:
    metadata: { labels: { app: sendbox-fleet-substrate } }
    spec:
      automountServiceAccountToken: false
      containers:
        - name: adapter
          image: registry.example.com/sendbox-fleet-substrate:0.1.0
          args: [--config, /etc/sendbox/substrate.yaml]
          ports: [{ containerPort: 9443 }]
          readinessProbe: { tcpSocket: { port: 9443 } }
          securityContext:
            runAsNonRoot: true
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities: { drop: [ALL] }
          volumeMounts:
            - { name: config, mountPath: /etc/sendbox, readOnly: true }
            - { name: token, mountPath: /run/fleet, readOnly: true }
            - { name: servicedns, mountPath: /run/servicedns, readOnly: true }
            - { name: podidentity, mountPath: /run/podidentity, readOnly: true }
      volumes:
        - name: config
          configMap: { name: sendbox-fleet-substrate }
        - name: token
          secret: { secretName: sendbox-fleet-token }
        - name: servicedns
          projected:
            sources:
              - podCertificate:
                  signerName: servicedns.podcert.ate.dev/identity
                  keyType: ECDSAP256
                  credentialBundlePath: credential-bundle.pem
        - name: podidentity
          projected:
            sources:
              - clusterTrustBundle:
                  signerName: podidentity.podcert.ate.dev/identity
                  labelSelector:
                    matchLabels: { podcert.ate.dev/canarying: live }
                  path: trust-bundle.pem
```

Add a NetworkPolicy that accepts port 9443 only from `atenet-egress` in
`ate-system`, and make sure Substrate's own policies let the gateway reach it.
