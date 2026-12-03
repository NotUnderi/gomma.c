/*
 * This C17 program uses POSIX processes, file descriptors, and a filesystem.
 * Enable the POSIX declarations before including any system headers.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef GOMMA_ORIGIN
#define GOMMA_ORIGIN "https://gm.hehexd.fi"
#endif
#define GOMMA_URL GOMMA_ORIGIN "/"
/* Size limit for the HTML response held in RAM. curl reads the upload from disk. */
#define RESPONSE_LIMIT (4 * 1024 * 1024)

/*
 * Run curl with a NULL-terminated argument vector and capture its stdout.
 * The caller owns the returned heap buffer. NULL indicates failure.
 */
static char *request(char *const args[])
{
    /* A pipe has a read descriptor at index 0 and a write descriptor at index 1. */
    int output[2];
    if (pipe(output) < 0) {
        perror("pipe");
        return NULL;
    }
    /* fork returns 0 in the child, its PID in the parent, or -1 on failure. */
    pid_t child = fork();
    if (child == 0) {
        /* Route stdout into the pipe. stderr still goes to the caller's stderr. */
        close(output[0]);
        if (dup2(output[1], STDOUT_FILENO) < 0)
            _exit(126);
        if (output[1] != STDOUT_FILENO)
            close(output[1]);
        /* execvp searches PATH and passes each argument directly to curl. */
        execvp(args[0], args);
        /* Execution reaches here only if execvp fails. _exit skips stdio flushing. */
        perror(args[0]);
        _exit(127);
    }
    /* EOF becomes visible once every copy of the pipe's write end is closed. */
    close(output[1]);
    if (child < 0) {
        perror("fork");
        close(output[0]);
        return NULL;
    }

    /*
     * Drain the pipe before waiting. A child writing to a full pipe blocks
     * until the parent reads. The extra byte lets us detect oversized HTML
     * and gives an in-limit response room for a C string terminator.
     */
    char *body = malloc(RESPONSE_LIMIT + 1);
    size_t used = 0;
    int complete = 0;
    if (body) {
        while (used < RESPONSE_LIMIT + 1) {
            ssize_t count = read(output[0], body + used, RESPONSE_LIMIT + 1 - used);
            /* A signal can interrupt a read. Retry it. A zero count means EOF. */
            if (count < 0 && errno == EINTR)
                continue;
            if (count <= 0) {
                complete = count == 0;
                break;
            }
            used += (size_t)count;
        }
    }
    close(output[0]);
    /* Reap the child even if allocation or reading failed. */
    int status;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (!complete || waited < 0 || !WIFEXITED(status) || WEXITSTATUS(status)) {
        free(body);
        return NULL;
    }
    body[used] = '\0';
    return body;
}

/*
 * Extract the first parenthesized group. regexec gives byte offsets into
 * the HTML, and strndup makes an owned copy that outlives that buffer.
 */
static char *capture(const char *html, const char *pattern)
{
    regex_t regex;
    if (regcomp(&regex, pattern, REG_EXTENDED | REG_ICASE) != 0)
        return NULL;
    regmatch_t matches[2];
    int found = regexec(&regex, html, 2, matches, 0) == 0;
    regfree(&regex);
    if (!found)
        return NULL;
    return strndup(html + matches[1].rm_so, matches[1].rm_eo - matches[1].rm_so);
}

static char *file_field(const char *path)
{
    /*
     * curl interprets @ as a file reference. Quote the path in curl's form
     * syntax so characters such as commas and semicolons stay in the path.
     * Each input byte can take up to two output bytes after escaping.
     */
    const char prefix[] = "file[]=@\"";
    size_t length = strlen(path);
    char *field = malloc(sizeof prefix + 2 * length + 4);
    if (!field)
        return NULL;
    char *out = field + strlen(prefix);
    memcpy(field, prefix, strlen(prefix));
    /* Prefix relative paths so a file named "-" is passed as "./-". */
    if (path[0] != '/') {
        *out++ = '.';
        *out++ = '/';
    }
    for (const char *p = path; *p; ++p) {
        if (*p == '\\' || *p == '"')
            *out++ = '\\';
        *out++ = *p;
    }
    *out++ = '"';
    *out = '\0';
    return field;
}

static int upload(const char *path, const char *name)
{
    /*
     * mkstemp replaces the Xs with a unique suffix and creates a private file.
     * Close our descriptor because both curl processes access it by pathname.
     */
    char cookies[] = "/tmp/gomma-cookies-XXXXXX";
    int fd = mkstemp(cookies);
    if (fd < 0) {
        perror("Creating cookie jar");
        return 1;
    }
    close(fd);

    /* Keep a failure default and let all later error paths share cleanup. */
    int result = 1;
    char *token = NULL;
    char *file = NULL;
    char *name_field = NULL;
    /* The form GET returns a hidden CSRF token and sets the CSRF cookie. */
    char *get[] = {
        "curl", "-q", "-fsS", "--connect-timeout", "15", "--max-time", "30",
        "--cookie-jar", cookies, GOMMA_URL, NULL
    };
    char *html = request(get);
    if (!html) {
        fputs("Could not retrieve Gömma's upload form.\n", stderr);
        goto done;
    }
    /* Match the current form markup, where name precedes value. */
    token = capture(html,
        "<input[[:space:]][^>]*name=[\"']csrfmiddlewaretoken[\"'][^>]*"
        "value=[\"']([[:alnum:]]+)[\"']");
    free(html);
    if (!token) {
        fputs("Gömma's upload form did not contain a CSRF token.\n", stderr);
        goto done;
    }

    char csrf_field[128];
    file = file_field(path);
    /* sizeof the literal includes the terminator needed by the full string. */
    name_field = malloc(sizeof "name=" + strlen(name));
    int size = snprintf(csrf_field, sizeof csrf_field, "csrfmiddlewaretoken=%s", token);
    if (!file || !name_field || size < 0 || (size_t)size >= sizeof csrf_field) {
        fputs("Could not prepare multipart form.\n", stderr);
        goto done;
    }
    sprintf(name_field, "name=%s", name);
    /*
     * Send the saved cookie and hidden token together. --form-string sends
     * values literally. --form lets curl open the file and encode the part.
     */
    char *post[] = {
        "curl", "-q", "-fsS", "--connect-timeout", "15", "--max-time", "600",
        "--cookie", cookies, "--referer", GOMMA_URL, "--header", "Origin: " GOMMA_ORIGIN,
        "--form-string", csrf_field, "--form", file,
        "--form-string", name_field, "--form-string", "upload=Upload", GOMMA_URL, NULL
    };
    html = request(post);
    if (!html) {
        fputs("Gömma upload request failed.\n", stderr);
        goto done;
    }
    /* HTTP success can still contain a form error. Look for an actual link. */
    char *link = capture(html,
        "https?://gm[.]hehexd[.]fi/f/([[:alnum:]_.~%-]+)");
    if (!link)
        link = capture(html, "href=[\"']/f/([[:alnum:]_.~%-]+)[\"']");
    free(html);
    if (link) {
        printf("%sf/%s\n", GOMMA_URL, link);
        free(link);
        result = 0;
    } else {
        fputs("Gömma's response did not contain an uploaded file link.\n", stderr);
    }

done:
    /* free(NULL) is safe for fields an earlier failure left unallocated. */
    unlink(cookies);
    free(token);
    free(file);
    free(name_field);
    return result;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        printf("Usage: %s <file> [name]\n", argv[0]);
        return 0;
    }
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "Usage: %s <file> [name]\n", argv[0]);
        return 1;
    }

    const char *path = argv[1];
    /*
     * Check for a readable regular file before making any network request.
     * Short-circuit evaluation keeps us from reading info if stat fails.
     */
    struct stat info;
    if (stat(path, &info) < 0 || !S_ISREG(info.st_mode) || access(path, R_OK) < 0) {
        fprintf(stderr, "Expected a readable regular file: %s\n", path);
        return 1;
    }
    return upload(path, argc == 3 ? argv[2] : "");
}
