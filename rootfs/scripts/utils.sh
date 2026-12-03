# Space-separated allowlist of hosts the mutex repo is allowed to live on.
# The repo token (x-access-token) is embedded in the remote URL, so the host
# must be constrained to trusted GitHub/GHES servers. Without this, a
# user-supplied github_server such as "evil.com" (or userinfo/"@" tricks) would
# cause the token to be sent to an attacker-controlled host (CWE-918/CWE-522).
# Default is github.com only: that is action.yml's default github_server and the
# sole host observed across all known callers (no consumer passes a GHES host).
# A GHES deployment can add its host via the GH_ACTION_MUTEX_ALLOWED_SERVERS env
# var (space-separated) without a code change.
GH_ACTION_MUTEX_ALLOWED_SERVERS="${GH_ACTION_MUTEX_ALLOWED_SERVERS:-github.com}"

# Validate the server/repository/token inputs and emit the authenticated
# remote URL. Exits non-zero (aborting the caller under `set -e`) on any
# invalid input so the token is never placed in an untrusted URL.
# args:
#   $1: github_server (bare hostname, e.g. github.com)
#   $2: repository (owner/repo)
#   $3: repo token
build_repo_url() {
	__gh_server=$1
	__gh_repository=$2
	__gh_token=$3

	# Host must be a bare hostname: no scheme, no userinfo ("@"), no path,
	# port or other characters that could redirect the credentialed request.
	case "$__gh_server" in
		"" | .* | *. | *..* | *[!A-Za-z0-9.-]*)
			1>&2 echo "Invalid github_server (expected a bare hostname): $__gh_server"
			exit 1
			;;
	esac

	# Host must be explicitly allowlisted.
	__server_allowed=0
	for __allowed_server in $GH_ACTION_MUTEX_ALLOWED_SERVERS; do
		if [ "$__gh_server" = "$__allowed_server" ]; then
			__server_allowed=1
			break
		fi
	done
	if [ "$__server_allowed" -ne 1 ]; then
		1>&2 echo "github_server '$__gh_server' is not in the allowlist ($GH_ACTION_MUTEX_ALLOWED_SERVERS)"
		exit 1
	fi

	# Repository must be exactly owner/repo with safe characters only.
	case "$__gh_repository" in
		"" | /* | */ | */*/* )
			1>&2 echo "Invalid repository (expected owner/repo): $__gh_repository"
			exit 1
			;;
	esac
	case "$__gh_repository" in
		*[!A-Za-z0-9._/-]*)
			1>&2 echo "Invalid repository (illegal characters): $__gh_repository"
			exit 1
			;;
	esac

	# Scheme is pinned to https and the host is now trusted/validated.
	printf 'https://x-access-token:%s@%s/%s' "$__gh_token" "$__gh_server" "$__gh_repository"
}

# Set up the mutex repo
# args:
#   $1: repo_url
set_up_repo() {
	__repo_url=$1

	git init --quiet
	git config --local user.name "github-bot" --quiet
	git config --local user.email "github-bot@users.noreply.github.com" --quiet
	git remote remove origin 2>/dev/null || true
	git remote add origin "$__repo_url"
}

# Update the branch to the latest from the remote. Or checkout to an orphan branch
# args:
#   $1: branch
update_branch() {
	__branch=$1

	# Reject anything that is not a valid git branch name before it reaches a
	# git command. This guards against argument injection (CWE-88): an
	# unvalidated value such as "-D", "--orphan" or "--upload-pack=..." would
	# otherwise be parsed as a git option rather than a branch name.
	if ! git check-ref-format --branch "$__branch" >/dev/null 2>&1; then
		1>&2 echo "Invalid branch name: $__branch"
		exit 1
	fi

	git switch --orphan "gh-action-mutex/temp-branch-$(date +%s)" --quiet
	git branch -D --quiet -- "$__branch" 2>/dev/null || true
	git fetch --quiet origin -- "$__branch" 2>/dev/null || true
	git checkout --quiet "$__branch" || git switch --orphan "$__branch" --quiet
}

# Add to the queue
# args:
#   $1: branch
#   $2: queue_file
#   $3: ticket_id
enqueue() {
	__branch=$1
	__queue_file=$2
	__ticket_id=$3

	__has_error=0

	echo "[$__ticket_id] Enqueuing to branch $__branch, file $__queue_file"

	update_branch "$__branch"

	touch $__queue_file

	# if we are not in the queue, add ourself to the queue
	if ! grep -qx "$__ticket_id" "$__queue_file" ; then
		echo "[$__ticket_id] Adding ourself to the queue file $__queue_file"
		echo "$__ticket_id" >> "$__queue_file"

		git add $__queue_file
		git commit -m "[$__ticket_id] Enqueue " --quiet

		set +e # allow errors
		git push --quiet --set-upstream origin -- "$__branch"
		__has_error=$((__has_error + $?))
		set -e
	fi

	if [ ! $__has_error -eq 0 ]; then
		sleep 1
		enqueue "$@"
	fi
}

# Wait for the lock to become available
# args:
#   $1: branch
#   $2: queue_file
#   $3: ticket_id
wait_for_lock() {
	__branch=$1
	__queue_file=$2
	__ticket_id=$3

	update_branch "$__branch"

	# if we are not the first in line, spin
	if [ -s $__queue_file ]; then
		cur_lock=$(head -n 1 $__queue_file)
		if [ "$cur_lock" != "$__ticket_id" ]; then
			echo "[$__ticket_id] Waiting for lock - Current lock assigned to [$cur_lock]"
			sleep 5
			wait_for_lock "$@"
		fi
	else
		echo "[$__ticket_id] $__queue_file unexpectedly empty, continuing"
	fi
}
# Remove from the queue, when locked by it or just enqueued
# args:
#   $1: branch
#   $2: queue_file
#   $3: ticket_id
dequeue() {
	__branch=$1
	__queue_file=$2
	__ticket_id=$3

	__has_error=0

	update_branch "$__branch"

	if [[ "$(head -n 1 $__queue_file)" == "$__ticket_id" ]]; then
		echo "[$__ticket_id] Unlocking"
		__message="[$__ticket_id] Unlock"
		# Remove top line
		sed -i '1d' "$__queue_file"
	elif grep -qx "$__ticket_id" "$__queue_file" ; then
		echo "[$__ticket_id] Dequeueing. We don't have the lock!"
		__message="[$__ticket_id] Dequeue"
		# Remove the matching line
		sed -i "/^${__ticket_id}$/d" $__queue_file
	else
		1>&2 echo "[$__ticket_id] Not in queue! Mutex file:"
		cat $__queue_file
		exit 1
	fi

	git add $__queue_file
	git commit -m "$__message" --quiet

	set +e # allow errors
	git push --set-upstream origin $__branch --quiet
	__has_error=$((__has_error + $?))
	set -e

	if [ ! $__has_error -eq 0 ]; then
		sleep 1
		dequeue "$@"
	fi
}

