package review

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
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

// maxThreadBodyRunes bounds the body text included in the review prompt.
const maxThreadBodyRunes = 240

// fetchUnresolvedBotThreads queries GitHub for unresolved review threads on
// req's PR and returns only those whose root comment was authored by the
// current authenticated viewer (the bot). Human threads are never included,
// and therefore can never be auto-resolved.
func fetchUnresolvedBotThreads(ctx context.Context, ghBin, token, repo string, prNumber int) ([]ReviewThread, error) {
	if !repoNamePattern.MatchString(repo) {
		return nil, fmt.Errorf("invalid repo %q", repo)
	}
	owner, name, _ := strings.Cut(repo, "/")

	query := `query($owner: String!, $name: String!, $number: Int!) {
  viewer {
    login
  }
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      reviewThreads(first: 100) {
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
	args := []string{
		"api", "graphql",
		"-f", "query=" + query,
		"-f", "owner=" + owner,
		"-f", "name=" + name,
		"-F", fmt.Sprintf("number=%d", prNumber),
	}
	out, err := runGH(ctx, ghBin, token, args, nil)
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
						Nodes []struct {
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
						} `json:"nodes"`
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

	viewer := strings.ToLower(strings.TrimSpace(resp.Data.Viewer.Login))
	if viewer == "" {
		return nil, fmt.Errorf("viewer login unavailable")
	}

	var threads []ReviewThread
	for _, node := range resp.Data.Repository.PullRequest.ReviewThreads.Nodes {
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
	return threads, nil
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
func resolveReviewThread(ctx context.Context, ghBin, token, threadID string) error {
	threadID = strings.TrimSpace(threadID)
	if threadID == "" {
		return fmt.Errorf("thread id is empty")
	}
	query := `mutation($id: ID!) {
  resolveReviewThread(input: {threadId: $id}) {
    thread {
      id
      isResolved
    }
  }
}`
	args := []string{
		"api", "graphql",
		"-f", "query=" + query,
		"-f", "id=" + threadID,
	}
	out, err := runGH(ctx, ghBin, token, args, nil)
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
