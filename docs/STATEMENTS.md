# Check a month of spending

Open **Health → Statements** or search Commands for **Monthly statements**.
The report starts with the current UTC month. Choose **Previous** or **Next**
to change months. Select a bar or move through the daily list with the arrow
keys to see recorded and estimated dollars and the number of unpriced calls.
A question mark marks a day with missing prices.

The statement reads this workspace's local ledger. A missing ledger makes
the statement unavailable. An empty month in a readable ledger has no recorded
calls. Neither result establishes the balance on a provider account.

## Compare a provider invoice

Use the usage portion of a provider's invoice for the same UTC month. Create
a UTF-8 CSV of up to 64 KiB with this header and one subtotal for each router.
Copy its name exactly as displayed in the statement.

```csv
month,provider,currency,amount
2026-02,example-a,USD,12.34
2026-02,example-b,USD,0.0021
```

Choose **Compare CSV**. The comparison uses nonnegative USD values with up
to eight decimal places. Exclude taxes, subscriptions, credits and fees.
Check the billing period, exchange rate and account coverage separately.
A provider that bills several routers or workspaces together needs a
breakdown before you can compare it here. Leave out any amount you cannot
attribute. The generic **Other provider** group cannot be matched.

| Result | How to read it |
| --- | --- |
| Agrees to cent | Both subtotals round to the same cent, with half cents rounded up. Recorded amounts may already include earlier estimates. |
| Estimate agrees | The subtotals agree after rounding and the statement used current prices to estimate at least one call. |
| Difference | Invoice minus known spend. A positive result means the invoice is higher. The raw difference can include fractions of a cent. |
| Incomplete | At least one call has no price. The difference is withheld. |
| No invoice / no ledger entry | One side is missing. No zero is substituted. |

Positive ledger amounts count once. A zero entry for a configured local
provider counts as zero. For other zero entries, the report uses token counts
and current rates where available. Changes to local settings can change
historical estimates. Known spend leaves out unpriced calls. Keep a dated
export before editing prices. Only the provider can confirm final charges.

## Save and inspect a statement

**Export CSV** writes a new file. It includes one summary, provider rows
and daily rows for the month. Filter by one row type to avoid counting
the same usage more than once. Provider rows include the most recent
successful comparison. Changing months or closing the window discards it.

The maintenance CLI shows the same figures and a text chart. Omit
`--invoice` and `--export` to view the ledger alone. Add `--json` for
machine-readable amounts as decimal strings.

```sh
workspace-care statement --workspace ./example --month 2026-02
workspace-care statement --workspace ./example --month 2026-02 \
  --invoice usage.csv --export statement-2026-02.csv --json
```

The report makes no provider requests and changes no spending limits.
Invoice totals remain in memory unless you export or redirect them.
CSV files are unencrypted and include provider names and costs. Use a
private folder, choose a new name and remove exported files separately.
Keep API keys, payment details and raw invoices out of feedback.
