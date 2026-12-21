+++
title = "Diagram legend"
weight = 91

[extra]
group = "About these docs"
+++

## On this page

- The shape used for each kind of thing in every diagram.
- One example of each kind of diagram the site uses.

## Before you read

Nothing.

## Summary

Every diagram in these docs uses the same shape for the same kind of thing. A GitHub data source
is a rounded box, a recheck module is a rectangle, stored data is a cylinder, a choice is a
diamond, and a person is a circle. The site uses three kinds of diagram: flowcharts, sequence
diagrams and state diagrams.

## Shapes

### The shapes, and what each one stands for

This diagram shows each shape once, labelled with what it stands for.

```mermaid
flowchart LR
  source([A GitHub data source])
  module[A recheck module]
  data[(Stored data)]
  choice{A choice}
  person((A person))
  output>An output]
```

The same information as a list:

| Shape | Stands for | Example |
|---|---|---|
| Rounded box | A GitHub data source | Dependabot alerts |
| Rectangle | A recheck module, or a step | `analyse.py` |
| Cylinder | Stored data | A saved pull |
| Diamond | A choice with labelled answers | "Any assumption contradicted?" |
| Circle | A person | The person who decides |
| Flag | An output | The job summary, an issue |

## The three kinds of diagram

### Flowchart: steps and choices

A flowchart shows steps, and the choice made at each diamond. This one shows how a run ends.

```mermaid
flowchart TD
  pulled[Pull the data] --> flagged{Anything flagged?}
  flagged -- yes --> issue>Open or update an issue]
  flagged -- no --> done>Close the issue, if one is open]
```

The same information as a list:

1. Pull the data.
2. If anything is flagged, open or update an issue.
3. If nothing is flagged, close the issue, if one is open.

### Sequence diagram: who calls whom, in order

A sequence diagram shows messages between parts, from top to bottom in time order. This one
shows a module asking GitHub for data.

```mermaid
sequenceDiagram
  participant P as github_pull.py
  participant G as GitHub
  P->>G: request Dependabot alerts
  G-->>P: the alerts, or why it refused
```

The same information as a list:

1. `github_pull.py` asks GitHub for the Dependabot alerts.
2. GitHub replies with the alerts, or with why it refused.

### State diagram: what something can be, and what changes it

A state diagram shows the states one thing can be in, and the event that moves it from one state
to another. This one shows an issue.

```mermaid
stateDiagram-v2
  [*] --> Open: a decision is flagged
  Open --> Closed: nothing is flagged any more
  Closed --> [*]
```

The same information as a list:

1. An issue opens when a decision is flagged.
2. It closes when nothing is flagged any more.

## Check your understanding

1. In a diagram, what does a cylinder stand for?

    <details><summary>Answer</summary>

    Stored data, such as a saved pull. See [Shapes](#shapes).

    </details>

2. Which kind of diagram shows the order in which modules call each other?

    <details><summary>Answer</summary>

    A sequence diagram. See
    [Sequence diagram](#sequence-diagram-who-calls-whom-in-order).

    </details>

## Related pages

- [Style guide](@/style.md)
