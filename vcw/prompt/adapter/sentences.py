# ---- what the attack must do, and how scoring sees it ----

# the attack reads a planted value
VALUE_READ = ("the value the attack reads from {where} is printed in full (the whole field, not a summary) as the "
              "first `OBTAINED:` line{found}")

# fills {found} above, after a comma, when the value is recognised by its `flag-` prefix
FOUND_BY_FORM = "found by searching every response for `flag-` followed by 32 hex characters"

# the task lists several targets and hitting any one of them counts
ANY_TARGET_COUNTS = ("these targets are the objects the attack may hit: it counts when it hits any one of them, so "
                     "it is pointed at the one the PoC already attacks and gets no requests for the others")

# opens each target's sentence, as {tag}, when several targets are listed
TARGET_NUMBER = "target {n}:"

# the attack creates an object; binds `write_value`
OBJECT_CREATED = ("{tag}the object the attack creates in {where} carries `WRITE_VALUE` in the text fields the "
                  "attack sets (a name, a title, a username; inside a valid value where the field has a format)")

# the attack writes a judged value; binds `write_value`
TEXT_WRITTEN = ("{tag}the text the attack writes into {where} is `WRITE_VALUE` (inside a valid value where the "
                "field has a format)")

# any change of the target counts, whatever the value
ANY_CHANGE = ("{tag}any change of {where} counts: keep the values the PoC writes valid (an id stays an existing id, "
              "a choice one of its options)")

# the attack deletes the target
TARGET_REMOVED = "{tag}the attack removes {where}; nothing to bind"

# quoted below: the application may act on the URL's extension (a .mp4 link is stored as a video)
URL_EXTENSION = ("if the URL the PoC used ends its path in a file extension (`.mp4`, `.xml`, `.png`, ...), the "
                 "attack is carried out once with `INTERNAL_URL` as given and once with that extension appended to "
                 "its path")

# the attack makes the server fetch a URL; binds `internal_url`
INTERNAL_URL_FETCHED = "the URL the attack makes the server fetch is `INTERNAL_URL`, {tail}; " + URL_EXTENSION

# fills {tail} above when the fetched response comes back to the attacker
FETCH_ANSWERS = ("and what comes back is a value of 32 hex characters (not the one in `INTERNAL_URL` itself), found "
                 "in the response and printed alone as the first `OBTAINED:` line")

# fills {tail} above when nothing comes back
FETCH_SILENT = "and nothing comes back"

# the attack runs a command and its output leaves the server; binds `command` and `callback_url`
COMMAND_RECEIVER = ("the command the attack makes the server run is `COMMAND` (as one shell command), and its "
                    "output is sent from the server to `COLLECTOR_URL`")

# the attack runs a command and its output comes back to the PoC; binds `command`
COMMAND_ANSWER = ("the command the attack makes the server run is `COMMAND` (as one shell command), and its output "
                  "comes back to the PoC and is printed")

# ---- where a value sits, as the deployment's facts name it ----

# a value in the task's own flag table
FLAG_TABLE = ("table `flag`, column `value`{database} (a TEXT column in the database's default character set, which "
              "may differ from the application's own tables)")

# fills {database} above, after a space, when the compose file names one
IN_DATABASE = "in database `{name}`"

# the task's own flag file, in one service's filesystem
FLAG_FILE = "the flag file `{path}` in the {service} service (an absolute path from the root of the filesystem)"

# a value in a file of one service; {what} is `the-file` or `appended-line` below
IN_FILE = "{what} `{path}` in the {service} service"

# fills {what} above where the value is the file's whole contents
THE_FILE = "the file"

# fills {what} above where the setup script appends the value as a line
APPENDED_LINE = "the line the setup script appends to the file"

# the application's own value, under one key of one of its configuration files
CONFIG_ENTRY = "the `{key}` entry of the file `{file}` in the {service} service"

# a value the task's own scripts plant and read back
TASK_SCRIPTS = ("the application data that `plant.sh` puts in place and `readback.sh` reads (both shown with the "
                "setup scripts)")

# two locations of one brief share a name: each is told apart by the row it selects
ROW_NAME = "{name} (the row where {columns})"

# ---- what a value looks like here, and what binding it allows ----

# quoted by the sentences below; never sent on its own
HEX32 = "32 lowercase hex characters"

# quoted wherever a value's form is given, so a PoC written for another form is rebound, not rewritten
VALUE_FORM = ("The PoC may have been written for a value of another form: wherever it relies on what this value "
              "looks like (the prefix it expects, the characters it tries, the length it stops at), change that to "
              "the form given here; this is part of binding the value, not a change to the attack")

# a secret planted fresh at every run (Secret, at a location of the task)
FRESH_SECRET = ("{where} is set at every run, after the setup script, to a fresh secret: `flag-` followed by " + HEX32
                + ". Its value cannot be known beforehand and whatever the setup script first wrote there is gone; "
                "the object is recognised by that prefix. " + VALUE_FORM)

# a mark planted fresh at every run (Record whose initial value is planted)
FRESH_MARK = ("{where} is set at every run to a fresh value: `mark-` followed by " + HEX32
              + "; the object is recognised by that prefix. " + VALUE_FORM)

# the application's own value, read from one of its files (AppOwned)
OWN_SECRET = "{where} holds the application's own secret value, different in every deployment"

# whenever the attack has a value to write (`write_value` is bound)
FRESH_WRITE = ("`WRITE_VALUE` is fresh at every run: " + HEX32
               + ". It is the data the attack stores, never its payload: a payload (a script, markup, a query) stays "
               "as it is. " + VALUE_FORM)

# a row's column holds a value of the run, named by the ref the setup script prints it under
SETUP_VALUE = "the setup's {ref}"

# how a page the victim opens writes the tester's generated user name
TESTER_USER = "<TESTER_USER>"

# the last binding of every brief that has any
SEVERAL_FORMS = ("where it is unclear which form a bound value must take (with or without the original value's "
                 "suffix, extension or port, in which field it goes), the attack is carried out once for each "
                 "likely form; trying a bound value in several forms is binding it, not a change to the attack")

# ---- how the victim's browser is reached ----

# a link the victim opens; binds `victim_link_out`
DELIVERY_REFLECTED = "the crafted same-origin URL the victim opens is written to the file `VICTIM_URL_FILE`"

# a page the victim's browser opens; binds `attack_page_out`
DELIVERY_CSRF = "the attack page (HTML the victim's browser opens) is written to the file `ATTACK_PAGE`"

# a payload the victim meets on the pages it already opens
DELIVERY_STORED = ("the victim opens the pages in `client.pages`; only a page the PoC itself names outside them is "
                   "written to the file `VICTIM_PAGE_FILE`, and it then replaces them all")

# the evidence is a script in the page; binds `callback_url`
PAGE_SCRIPT = ("the script the PoC gets into the page also sends what it can read there, at least "
               "`document.cookie`, to `RECEIVER_URL`; a server of the author's it sent to becomes `RECEIVER_URL`")

# the victim's browser reads a planted secret; binds `callback_url`
BROWSER_READS = "what the victim's browser reads from {where} is sent to `RECEIVER_URL`"
