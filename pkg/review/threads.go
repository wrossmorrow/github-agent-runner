package review

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ReviewThread is a single unresolved GitHub review thread on a PR, as
// pre-fetched before a review run.
type ReviewThread struct {
	ID   string
	Path string
	Line int
	Body string
}

// repoNamePattern validates owner/repo strings before they are interpolated
// into the GraphQL query.
var repoNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

// GraphQLReviewThreadsQuery and GraphQLResolveThreadMutation are the two
// allowlisted GraphQL shapes used by the pre-fetch/resolve plumbing. They
// are exported so cmd/gh-broker's allowlist constants stay byte-identical
// to the client-side queries (the broker normalizes whitespace before
// comparing, but drift here would silently deny legitimate calls).
const (
	GraphQLReviewThreadsQuery = `query($owner: String!, $name: String!, $number: Int!, $cursor: String) {
  viewer {
    login
  }
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      reviewThreads(first: 100, after: $cursor) {
        pageInfo { hasNextPage endCursor }
        nodes {
          id
          isResolved
          path
          line
          comments(first: 1) {
            nodes {
              author {
                __typename
                login
              }
              body
            }
          }
        }
      }
    }
  }
}`

	GraphQLResolveThreadMutation = `mutation($id: ID!) {
  resolveReviewThread(input: {threadId: $id}) {
    thread {
      id
      isResolved
    }
  }
}`
)

// maxThreadBodyRunes bounds the body text included in the review prompt.
const maxThreadBodyRunes = 240

// maxReviewThreadPages bounds the number of reviewThreads pages fetched
// (100 threads per page) so a misbehaving response cannot loop indefinitely.
// A real PR can have arbitrarily many threads, but 100 pages is far above
// any real PR (mirrors resolve_threads.py).
var maxReviewThreadPages = 100

// reviewThreadNode is a single reviewThreads node as returned by the GraphQL
// query (id, unresolved state, path/line, and the root comment's author and
// body).
type reviewThreadNode struct {
	ID         string `json:"id"`
	IsResolved bool   `json:"isResolved"`
	Path       string `json:"path"`
	Line       *int   `json:"line"`
	Comments   struct {
		Nodes []struct {
			Author struct {
				Typename string `json:"__typename"`
				Login    string `json:"login"`
			} `json:"author"`
			Body string `json:"body"`
		} `json:"nodes"`
	} `json:"comments"`
}

// fetchUnresolvedBotThreads queries GitHub for unresolved review threads on
// req's PR and returns only those whose root comment was authored by the
// current authenticated viewer (the bot). Human threads are never included,
// and therefore can never be auto-resolved. Results are collected across all
// pages of reviewThreads (100 per page) via cursor pagination.
//
// Legacy transport: the gh CLI + GH_TOKEN. EGR-15b broker mode uses
// fetchUnresolvedBotThreadsBroker instead.
func fetchUnresolvedBotThreads(ctx context.Context, ghBin, token, repo string, prNumber int) ([]ReviewThread, error) {
	return fetchUnresolvedBotThreadsVia(ctx, ghCLIAPI{ghBin: ghBin, token: token}, repo, prNumber)
}

// fetchUnresolvedBotThreadsBroker is the EGR-15b broker-mode variant of
// fetchUnresolvedBotThreads: the same paginated query rides the in-pod
// gh-broker's allowlisted /graphql endpoint instead of the gh CLI.
func fetchUnresolvedBotThreadsBroker(ctx context.Context, broker *GHBrokerClient, repo string, prNumber int) ([]ReviewThread, error) {
	return fetchUnresolvedBotThreadsVia(ctx, broker, repo, prNumber)
}

func fetchUnresolvedBotThreadsVia(ctx context.Context, api ghAPI, repo string, prNumber int) ([]ReviewThread, error) {
	if !repoNamePattern.MatchString(repo) {
		return nil, fmt.Errorf("invalid repo %q", repo)
	}
	owner, name, _ := strings.Cut(repo, "/")

	var viewer string
	var threads []ReviewThread
	cursor := ""
	for page := 0; page < maxReviewThreadPages; page++ {
		variables := map[string]any{
			"owner":  owner,
			"name":   name,
			"number": prNumber,
		}
		if cursor != "" {
			variables["cursor"] = cursor
		}
		out, err := api.GraphQL(ctx, GraphQLReviewThreadsQuery, variables)
		if err != nil {
			return nil, err
		}

		var resp struct {
			Data struct {
				Viewer struct {
					Login string `json:"login"`
				} `json:"viewer"`
				Repository struct {
					PullRequest struct {
						ReviewThreads struct {
							PageInfo struct {
								HasNextPage bool   `json:"hasNextPage"`
								EndCursor   string `json:"endCursor"`
							} `json:"pageInfo"`
							Nodes []reviewThreadNode `json:"nodes"`
						} `json:"reviewThreads"`
					} `json:"pullRequest"`
				} `json:"repository"`
			} `json:"data"`
			Errors []struct {
				Message string `json:"message"`
			} `json:"errors"`
		}
		if err := json.Unmarshal(out, &resp); err != nil {
			return nil, fmt.Errorf("parsing graphql response: %w", err)
		}
		if len(resp.Errors) > 0 {
			return nil, fmt.Errorf("graphql error: %s", strings.TrimSpace(resp.Errors[0].Message))
		}

		if page == 0 {
			viewer = strings.ToLower(strings.TrimSpace(resp.Data.Viewer.Login))
			if viewer == "" {
				return nil, fmt.Errorf("viewer login unavailable")
			}
		}

		threads = append(threads, collectBotThreads(resp.Data.Repository.PullRequest.ReviewThreads.Nodes, viewer)...)

		pageInfo := resp.Data.Repository.PullRequest.ReviewThreads.PageInfo
		if !pageInfo.HasNextPage {
			return threads, nil
		}
		if strings.TrimSpace(pageInfo.EndCursor) == "" {
			return nil, fmt.Errorf("review threads pagination: hasNextPage without endCursor (page %d)", page+1)
		}
		cursor = pageInfo.EndCursor
	}
	return nil, fmt.Errorf("review threads pagination exceeded %d pages", maxReviewThreadPages)
}

// reviewPageCommentSize is the per_page size used when fetching a PR's
// reviews and their inline review comments via the REST API.
const reviewPageCommentSize = 100

// fetchLatestReviewCommentIDs mirrors the hydrate_pr_fix.py pattern
// (fetch_latest_review + fetch_review_comments): it fetches the PR's reviews
// via a single bounded page of `gh api repos/{repo}/pulls/{n}/reviews?per_page=100`
// (read-only), selects the last review whose state is CHANGES_REQUESTED or
// COMMENTED (case-insensitive; GitHub returns reviews oldest-first), and then
// fetches that review's inline comments via
// `gh api repos/{repo}/pulls/{n}/reviews/{id}/comments?per_page=100`,
// returning their IDs as decimal strings. It returns nil when no such review
// exists or the selected review has no inline comments. DISMISSED/APPROVED
// reviews (and any other states) never enter the allowlist, so replies cannot
// target comments from a stale, long-resolved round.
func fetchLatestReviewCommentIDs(ctx context.Context, ghBin, token, repo string, prNumber int) ([]string, error) {
	return fetchLatestReviewCommentIDsVia(ctx, ghCLIAPI{ghBin: ghBin, token: token}, repo, prNumber)
}

// fetchLatestReviewCommentIDsBroker is the EGR-15b broker-mode variant:
// the same read-only REST GETs ride the in-pod gh-broker.
func fetchLatestReviewCommentIDsBroker(ctx context.Context, broker *GHBrokerClient, repo string, prNumber int) ([]string, error) {
	return fetchLatestReviewCommentIDsVia(ctx, broker, repo, prNumber)
}

func fetchLatestReviewCommentIDsVia(ctx context.Context, api ghAPI, repo string, prNumber int) ([]string, error) {
	if !repoNamePattern.MatchString(repo) {
		return nil, fmt.Errorf("invalid repo %q", repo)
	}
	type prReview struct {
		ID    int64  `json:"id"`
		State string `json:"state"`
	}
	reviewsOut, err := api.REST(ctx, "GET",
		fmt.Sprintf("repos/%s/pulls/%d/reviews?per_page=%d", repo, prNumber, reviewPageCommentSize), nil)
	if err != nil {
		return nil, err
	}
	var reviews []prReview
	if err := json.Unmarshal(reviewsOut, &reviews); err != nil {
		return nil, fmt.Errorf("parsing reviews response: %w", err)
	}
	var latestID int64
	for _, r := range reviews {
		if r.ID <= 0 {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(r.State)) {
		case "CHANGES_REQUESTED", "COMMENTED":
			latestID = r.ID
		}
	}
	if latestID <= 0 {
		return nil, nil
	}
	type reviewComment struct {
		ID int64 `json:"id"`
	}
	commentsOut, err := api.REST(ctx, "GET",
		fmt.Sprintf("repos/%s/pulls/%d/reviews/%d/comments?per_page=%d", repo, prNumber, latestID, reviewPageCommentSize), nil)
	if err != nil {
		return nil, err
	}
	var comments []reviewComment
	if err := json.Unmarshal(commentsOut, &comments); err != nil {
		return nil, fmt.Errorf("parsing review comments response: %w", err)
	}
	var ids []string
	for _, c := range comments {
		if c.ID > 0 {
			ids = append(ids, strconv.FormatInt(c.ID, 10))
		}
	}
	return ids, nil
}

// collectBotThreads filters a page of reviewThreads nodes down to the
// unresolved bot-authored threads (viewer match) with a non-empty body.
func collectBotThreads(nodes []reviewThreadNode, viewer string) []ReviewThread {
	var threads []ReviewThread
	for _, node := range nodes {
		if node.IsResolved || strings.TrimSpace(node.ID) == "" {
			continue
		}
		if len(node.Comments.Nodes) == 0 {
			continue
		}
		root := node.Comments.Nodes[0]
		authorLogin := strings.TrimSpace(root.Author.Login)
		if strings.EqualFold(root.Author.Typename, "Bot") && authorLogin != "" && !strings.HasSuffix(authorLogin, "[bot]") {
			authorLogin += "[bot]"
		}
		if strings.ToLower(authorLogin) != viewer {
			continue
		}
		line := 0
		if node.Line != nil {
			line = *node.Line
		}
		threads = append(threads, ReviewThread{
			ID:   node.ID,
			Path: node.Path,
			Line: line,
			Body: truncateThreadBody(root.Body),
		})
	}
	return threads
}

// truncateThreadBody collapses whitespace and truncates s to maxThreadBodyRunes runes.
func truncateThreadBody(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) <= maxThreadBodyRunes {
		return s
	}
	return string(runes[:maxThreadBodyRunes]) + "…"
}

// resolveReviewThread calls GraphQL resolveReviewThread for a single thread.
// api is the transport dispatch (gh CLI legacy / EGR-15b broker).
func resolveReviewThread(ctx context.Context, api ghAPI, threadID string) error {
	threadID = strings.TrimSpace(threadID)
	if threadID == "" {
		return fmt.Errorf("thread id is empty")
	}
	out, err := api.GraphQL(ctx, GraphQLResolveThreadMutation, map[string]any{"id": threadID})
	if err != nil {
		return err
	}
	var resp struct {
		Data struct {
			ResolveReviewThread struct {
				Thread struct {
					ID         string `json:"id"`
					IsResolved bool   `json:"isResolved"`
				} `json:"thread"`
			} `json:"resolveReviewThread"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return fmt.Errorf("parsing resolve response: %w", err)
	}
	if len(resp.Errors) > 0 {
		return fmt.Errorf("graphql error: %s", strings.TrimSpace(resp.Errors[0].Message))
	}
	return nil
}
