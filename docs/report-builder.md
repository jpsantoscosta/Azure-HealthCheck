# Report builder

The report builder turns the evidence JSON of the `AzHealthCheck` module into a Word report for a client. You write the wording. The builder adds the tables, the counts, the links, the action plan and the appendices, and it stops when your text and the evidence do not match.

It runs from a clone of this repository and is not published yet.

What it does not do:

- It does not connect to Azure. It reads the evidence file and nothing else about the tenant.
- It does not write the observations, the recommendations or the summary. `draft` leaves them empty for you.
- It does not check that your statements are true. It checks that they are there, that the IDs exist and that the evidence has not changed since you wrote them.

> The evidence file, the findings file and the report hold client data: tenant and subscription IDs, resource names and the sign-in name of the person who ran the collection. Keep them in a folder outside the clone. `draft` and `build` refuse to write inside a clone.

## What you need

- Windows PowerShell 5.1 or PowerShell 7, for the commands below.
- Python 3.11 or later.
- [uv](https://docs.astral.sh/uv/). It downloads the Python packages the first time you run the builder.
- A clone of the `main` branch of this repository. The builder compares its check catalog with the one that the evidence was collected with. It stops when the first number of the version differs, or when the evidence has a check that the builder does not know. When only the second number differs, it gives a warning.
- Microsoft Word on Windows, if you want the contents list filled in or a PDF. Without Word the builder still writes the report.

## From evidence to report

Collect the evidence with the module, as the [README](../README.md) describes, and put the `.evidence.json` file in a folder for this client. Open PowerShell in the root of the clone.

Run this in every new PowerShell window, and again after each collection. It changes no files. Change the two paths to your own. `$brand` is only needed for [your company's look](#your-companys-look).

```powershell
$folder = "C:\HealthChecks\client"
$brand = "C:\HealthChecks\company\brand.yaml"
$evidence = (Get-ChildItem $folder -Filter *.evidence.json | Sort-Object LastWriteTime | Select-Object -Last 1).FullName
```

For a new client, copy the example engagement file. A file that is already there is left as it is.

```powershell
if (-not (Test-Path "$folder\engagement.yaml")) {
    Copy-Item examples\engagement.example.yaml "$folder\engagement.yaml"
}
```

1. Write the findings file. It lists every check that failed.

   ```powershell
   uv run --project report azhc-report draft --evidence $evidence --findings "$folder\findings.yaml"
   ```

2. Fill in `engagement.yaml` and `findings.yaml`, then check them. Repeat this until there are no errors.

   ```powershell
   uv run --project report azhc-report validate --engagement "$folder\engagement.yaml" --findings "$folder\findings.yaml" --evidence $evidence
   ```

3. Build the report.

   ```powershell
   uv run --project report azhc-report build --engagement "$folder\engagement.yaml" --findings "$folder\findings.yaml" --evidence $evidence
   ```

Each command prints the tenant ID and the names of the subscriptions in the evidence. `validate` and `build` also print the client. Check that they belong together.

The report is saved beside the engagement file. Its name is made from the client, the title, the month and the version, for example `<Client> - Azure Health Check - Jun 2027 - v0.1.docx`. Give the document a new version for each report you send.

These options belong to `build`. `validate` accepts `--brand` too.

| Option | What it does |
|--------|--------------|
| `--brand` | Uses the look of your company. See [Your company's look](#your-companys-look) |
| `--out` | Saves the report in another folder, which must exist |
| `--overwrite` | Replaces a report or PDF that has the same name |
| `--pdf` | Also saves a PDF. It needs Word |
| `--no-word` | Does not start Word. It cannot be used with `--pdf` |

To build the same version again, with a PDF:

```powershell
uv run --project report azhc-report build --engagement "$folder\engagement.yaml" --findings "$folder\findings.yaml" --evidence $evidence --overwrite --pdf
```

To save the report in another folder without starting Word:

```powershell
New-Item -ItemType Directory -Force "$folder\review"
uv run --project report azhc-report build --engagement "$folder\engagement.yaml" --findings "$folder\findings.yaml" --evidence $evidence --out "$folder\review" --no-word
```

## The engagement file

`engagement.yaml` holds what does not come from Azure: the client, the document, its versions and the people who approve it. The smallest file that works is this one.

```yaml
client:
  name: "<Client>"
document:
  title: "Azure Health Check"
  version: "0.1"
  status: "Draft"
  date: "2027-06-30"
  author: "<Author>"
revisions:
  - version: "0.1"
    date: "2027-06-30"
    author: "<Author>"
    change: "First draft"
```

`examples/engagement.example.yaml` has the other fields: the consultancy, approvers, distribution, scope, requirements and assumptions. A field you leave blank is left out of the report. Write the client's tenant ID in `tenantId`, under `client`. It is optional. With it, `validate` and `build` stop when the evidence is from another tenant.

Keep the quotes around the version, because 0.10 without quotes is a number and can lose its zero. `validate` gives a warning when the version is not in `revisions`, or when the date of the document is before the evidence was collected.

The signature column is always empty in the report. People sign there by hand.

## The findings file

`draft` writes `findings.yaml` with one block for each failed check. The comments above each block quote the criterion and the recommendation of the catalog.

Write these parts:

- `executiveSummary`: the opening, and what to fix first.
- `environmentSummary`: what the subscriptions hold.
- `sections`: a short introduction for each section.
- `observation` and `recommendation` in each finding.
- `actionPlan`: the steps, in order. Every finding in the report needs a step that names it.
- `openQuestions`: what the evidence does not answer.

These fields take a list, where each line that starts with `-` is one paragraph: `opening`, `environmentSummary`, each entry of `sections`, `observation` and `recommendation`.

These fields take one text: `text` in `priorities`, `action`, `question`, `how`, `reason`, `severityReason`, and `title`, `why` and `affected` in your own findings.

Put IDs such as STG-003 in your text as they are. They become links in the report. `validate` gives a warning when your text names a check that has no finding in the report, and says why there is none. Leave `basis`, `asked`, `draftKey` and everything under `evidence` at the top as `draft` wrote them.

The summary looks like this. `checks` lists the findings that the point is about.

```yaml
executiveSummary:
  opening:
    - "<What was read, and what was found.>"
  priorities:
    - text: "<What to fix first, and why.>"
      checks: [STG-003]
```

To leave a finding out of the report, set `include: false`. `validate` gives a warning, so that it is never left out by accident. You can also change `severity` to Red, Amber or Green. If you make it lower than the default of the check, write why in `severityReason`, on the line below `severity`. The report then tells the client the default severity, the new one and your reason:

```yaml
findings:
  STG-003:
    severity: Amber
    severityReason: "<Why the risk is lower here.>"
```

Change only these lines in the block that is already there. `validate` and `build` stop when the reason is missing. Your own findings have no default, so they need no reason.

### The action plan

`after` holds the numbers of the steps that must come first. The first step is 1. The owner and the date stay empty in the report for the client to fill in. If you remove or move a step, the numbers of the steps after it change, so check the numbers under `after` in the later steps.

```yaml
actionPlan:
  - action: "<The first step.>"
    findings: [STG-003]
    after: []
  - action: "<A step that waits for step 1.>"
    findings: [STG-005]
    after: [1]
```

### Open questions

`related` is the ID of a check or a finding, or empty.

```yaml
openQuestions:
  - question: "<What the evidence does not show.>"
    how: "<How the client can find out.>"
    related: STG-004
```

### Accepted risks

When the client accepts a risk for one resource, add it to the finding. This works for findings from checks. Your own findings, with an ID that starts with CON, cannot have exceptions. All four fields are required. The resource stays in the report and is shown as accepted. The review date cannot be before the date of the document.

```yaml
findings:
  STG-003:
    exceptions:
      - resource: "<storage account name>"
        reason: "<Why the client accepts it.>"
        acceptedBy: "<Name>"
        reviewDate: "2027-12-31"
```

Add only the `exceptions` lines to the block that is already there. If two resources have the same name, write the full resource ID.

### Your own findings

A finding that no check makes gets an ID that starts with CON. With `evidence`, the builder picks the rows of a check, counts them and makes the table.

```yaml
consultantFindings:
  CON-001:
    title: "<Title>"
    section: Business Continuity
    severity: Amber
    ncsc: [CSP 2]
    why: "<What happens if nobody fixes it.>"
    observation:
      - "<What you found.>"
    recommendation:
      - "<What to do.>"
    references:
      - title: Azure Storage redundancy
        url: "https://learn.microsoft.com/en-us/azure/storage/common/storage-redundancy"
    evidence:
      from: STG-001
      where: {Replication: Standard_LRS}
      columns: [StorageAccountName, ResourceGroup, Replication]
```

Run `draft` again after you add one, so that it counts the rows. Then add a step for it to the action plan.

If the finding does not come from the evidence file, leave `evidence` out and say what is affected in words, for example `affected: "<2 virtual machines>"`.

With `include: false`, the report does not mention your finding at all. A failed check that you leave out is different: Appendix B still shows it as "Not in this report".

### When you collect the evidence again

Put the new evidence file in the same folder. Run the block that sets `$folder` and `$evidence` first, so that `$evidence` is the new file. Then run `draft` again with the same findings file. Your text and comments stay.

- A finding whose resources changed gets `recheck: true`. Read its wording against the new evidence, correct it, and set `recheck: false`. `build` stops until you do.
- A finding that is gone gets `include: false` and a comment. Remove the text and actions that still mention it, and check the numbers under `after` in the later steps.
- A new finding is added with empty wording.
- `reviewedBy` is cleared, also when no finding changed, because someone must review the report again.

Read the opening, the environment summary and the section introductions again after every collection, and any dates and percentages in your text. `draft` cannot see whether they are still right.

`draft` gives a warning when the evidence is older than the evidence the file was written for. If you run it again on the same evidence, `reviewedBy` stays.

Use one findings file for each client. The builder refuses evidence from another tenant. `draft` also refuses a file that has wording and no `evidence.tenantId`, because it cannot tell which tenant the wording is about.

### Draft and Final

Every report starts as Draft, and the report says so. When someone has reviewed it, write their name in `findings.yaml`:

```yaml
reviewedBy: "<Reviewer>"
```

Then set `status: "Final"` and the new version in `engagement.yaml`, and add a revision. A Final report without a reviewer is not built.

## Your company's look

Keep one brand file for all clients, in a folder of its own outside the clone. `$brand` holds its path. Copy the example once. A file that is already there is left as it is.

```powershell
if (-not (Test-Path $brand)) {
    New-Item -ItemType Directory -Force (Split-Path $brand)
    Copy-Item examples\brand.example.yaml $brand
}
```

All fields are optional. A path starts from the folder that holds the brand file.

```yaml
template: 'company.docx'
logo: 'logo.png'
accent: "1F3A5F"
accentText: "FFFFFF"
```

```powershell
uv run --project report azhc-report build --engagement "$folder\engagement.yaml" --findings "$folder\findings.yaml" --evidence $evidence --brand $brand --overwrite
```

`severity` in the brand file changes the names and colours of Red, Amber and Green. The three names must differ, and a severity cannot take the name of another one. If you change a name, use the new name in your own text too, because the builder does not change your text.

### Prepare the Word document

Start from a report or a letter in your company's look, saved as `.docx` or `.dotx`. The builder never changes that file.

Put `{{report}}` on a line of its own where the report goes. The pages before and after it are kept, such as your cover and your legal page. Without `{{report}}`, all text in the body is removed and the builder makes the cover. The headers, the footers, the page size and the fonts are still yours.

These fields can go in the pages you keep, in headers and footers and in text boxes.

| Field | Filled in with |
|-------|----------------|
| `{{title}}` | The title of the document |
| `{{client}}` | The name of the client |
| `{{reference}}` | The client's reference |
| `{{consultancy}}` | The name of the consultancy |
| `{{author}}` | The author |
| `{{date}}` | The date of the document |
| `{{version}}` | The version |
| `{{status}}` | Draft or Final |
| `{{logo}}` | The picture from the brand file |

Put `{{status}}` in a header or footer, so that every page of a draft says it is one.

Comments and document properties do not go into the report. Tracked changes are accepted first.

`build` lists the text it kept from your document. Read that list each time. A company document is often an old report, and the name of another client in it would go to this one.

## The Word step

The contents list and the page numbers need Word, because only Word knows where each page ends. After the report is written, `build` starts a hidden Word, opens a copy of the report, fills them in and closes that Word.

- It runs only when no Word is open, and it never closes a Word that is yours.
- Do not open a Word file while it runs, or an Excel file with Word objects in it. Windows can give your file to the hidden Word, where you cannot see it.
- If Word is open or not installed, the step is skipped and the report is still written. Word then asks to update the fields when you open the report. Answer Yes.
- Use `--no-word` to skip the step yourself.
- `--pdf` needs this step. The first PDF can take a minute or more, because Windows looks for its printers first. The builder stops waiting after 80 seconds for the contents list and after 180 seconds for the PDF.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | The command did its work. For `build`, the report is written, also when the Word step was skipped. For `validate`, there are no errors, but there may be warnings |
| 1 | `validate` or `build` found errors in the files. No report was built |
| 2 | Something else stopped the command, such as a file that cannot be read. If the message says that the report is written, only the Word step failed |

## Common messages

| Message | What to do |
|---------|------------|
| `the text is empty. Write it.` | Fill in the field that the message names |
| `no action in actionPlan names it. Add one.` | Add a step to `actionPlan` with that ID under `findings` |
| `recheck is true.` | Compare the wording with the new evidence, then set `recheck: false` |
| `the wording was written for different evidence` | Run `draft` again with this evidence |
| `Findings file: it was written for tenant` | You gave the evidence of one client and the findings of another. Use files of one client |
| `Engagement file, client.tenantId` | The evidence is from another tenant than the client's. Use the evidence of this client, or correct the ID |
| `evidence.tenantId is missing and the file has wording` | If the wording is about the tenant that the message names, write that ID in `evidence.tenantId`. If not, use a new findings file |
| `has no finding in the report, because` | A warning. The message says why. Check that your text is right about that check |
| `and the default is` | You lowered the severity. Write why in `severityReason`, or set the default again |
| `has a severityReason, and its severity is not lower` | A warning. Remove the reason, or correct the severity |
| `looks like a placeholder.` | A warning. Write your own text there |
| `reviewedBy is empty and document.status is Final.` | Write who reviewed the report, or set the status to Draft |
| `there is a long dash.` | Use a comma or a full stop |
| `looks like a resource name and is not in the evidence.` | A warning. Check the spelling of the name |
| `was not assessed` | A warning. The collector could not read something. Say so in the report, or fix the permission and collect again |
| `this is inside a clone of the Azure-HealthCheck repository.` | Use a folder outside the clone |
| `this report exists already.` | Add `--overwrite`, or give the document a new version |
| `this report is open in Word.` | Close it and run `build` again |
| `Word step skipped: Word is open.` | Open the report and answer Yes, or close Word and build again with `--overwrite`. If you see no Word window, look for a hidden Word in Task Manager |
| `The template has fields that the builder does not know` | Correct the field in your Word document. The message lists the ones you can use |
