# Architecture decision records

One file per decision whose consequences outlive the change that made it,
numbered in the order the decisions were taken. Numbers are append-only. An
ADR is amended by a dated addendum inside it, never by a silent edit and
never by renumbering.

Each record has four parts: the context that forced a choice, the decision,
what follows from it, and what was considered and not done.

## Index

- [001](001-pqxk-four-acts.md): the handshake is pqXK in four explicit
  acts over pq-sphinx's `kem.Scheme`, with BOLT 8's symmetric layer kept,
  and not XK with the hybrid forward secrecy extension.
