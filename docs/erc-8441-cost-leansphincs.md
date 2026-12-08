# Proposed Cost addition for ERC-8441 (draft for Sirius)

Sirius is an independent ERC-8441 implementer. namnc is the author of the spec. This is a proposed wording only. It has not been opened as a pull request and should not be committed to ethereum/ERCs without Sirius's yes.

The existing Prague Cost tables stay as they are. The measured spend of 21,000 gas is an ECDSA transfer. The addition below would follow the payment end-to-end table.

Suggested insertion after the paragraph that begins "The measured payment announces, funds the derived address...":

```markdown
**Later leanSPHINCS spend (estimate, not measured in this ERC).**

Scheme 3 still spends with secp256k1, as specified above. The figures in this paragraph are estimates for an unaggregated leanSPHINCS spend of a stealth output, once such a path exists (for example an EIP-8141 VERIFY frame). They are not `gasUsed` from the Prague measurements in the tables above.

On 7 December 2026, qu0b wrote in [ethereum/pm#2328](https://github.com/ethereum/pm/issues/2328#issuecomment-7478586327) that, unaggregated, 7,740 B versus 4,660 B leanSPHINCS is about 520k versus 322k calldata floor gas. Those two sizes are the numbers to use. The comment does not state a 5.7 kB signature and does not state a 144-bit security level.

A 21,000 + 64 x signature-bytes check is 319,240 and 516,360, next to the rounded 322k and 520k citations. Using the cited rounded floors with already-measured Glamsterdam receipts (scheme 3 announce with native-token metadata 105,368, first fund of a fresh stealth EOA 204,600, ECDSA sweep 21,000):

| | announce (measured) | fund (measured) | spend | total gas |
|---|---:|---:|---:|---:|
| schemeId 3, ECDSA spend | 105368 | 204600 | 21000 (measured) | 330968 |
| schemeId 3, 4,660 B leanSPHINCS | 105368 | 204600 | 322000 (estimate) | 631968 |
| schemeId 3, 7,740 B leanSPHINCS | 105368 | 204600 | 520000 (estimate) | 829968 |

The four-step cycle that also includes a first-time `registerKeys(3, 1250 B)` at the measured 4,563,569 gas is 4,894,537 with ECDSA spend, 5,195,537 with the 4,660 B estimate, and 5,393,537 with the 7,740 B estimate. The estimated spend floor is already above the measured 204,600 cost of creating a fresh account. These leanSPHINCS totals have not been measured on a PQ devnet.
```

Nothing else in the Cost section needs to change for this update.
