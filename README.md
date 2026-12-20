# aws-guardduty-slack-integration-go

AWS Lambda function that posts Amazon GuardDuty findings to a Slack channel.

## Features

- Posts each GuardDuty finding as EventBridge delivers it
- Messages show title, severity, region, account and description
- Severity labels follow GuardDuty's ranges: low, medium, high and critical
- A button opens the finding in the console through your AWS access portal
- Needs no AWS permissions beyond writing logs

## How it works

EventBridge invokes the function for each `GuardDuty Finding` event. The
function posts every finding it receives to Slack, so any filtering happens in
the EventBridge rule.

## Usage

1. Create a Slack app with the `chat:write` and `chat:write.public` bot scopes,
   install it to your workspace and copy the bot token (`xoxb-...`).
2. Build the function:

   ```sh
   mkdir -p dist
   GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o dist/bootstrap .
   cd dist && zip deployment.zip bootstrap
   ```

3. Create a Lambda function from `dist/deployment.zip` with runtime
   `provided.al2023`, handler `bootstrap` and architecture `x86_64`, and set
   the variables below. Its role needs only `AWSLambdaBasicExecutionRole`.
4. Create an EventBridge rule with this pattern and the function as its target:

   ```json
   {
     "source": ["aws.guardduty"],
     "detail-type": ["GuardDuty Finding"]
   }
   ```

To cut volume, filter by severity in the same pattern; for high and critical
findings only, add `"detail": {"severity": [{"numeric": [">=", 7]}]}`.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `APP_SLACK_TOKEN` | | Required. Slack bot token. |
| `APP_SLACK_CHANNEL` | | Required. Slack channel ID. |
| `APP_AWS_ACCESS_PORTAL_URL` | | Required. AWS access portal URL that console links sign in through. |
| `APP_AWS_ACCESS_ROLE_NAME` | | Required. Role to sign in with through the portal. |
| `APP_AWS_CONSOLE_URL` | `https://console.aws.amazon.com` | Base URL for console links. |
| `APP_DEBUG_ENABLED` | `false` | Log each finding's ID and severity. |

The function logs every event it receives, whatever `APP_DEBUG_ENABLED` says.

## Development

```sh
go run .  # post the findings in fixtures/samples.json to Slack
```

Outside Lambda, the binary replays the samples instead of serving events. It
reads its settings from `.env`; copy `.env.example` to start.

## License

Apache-2.0. See [LICENSE](LICENSE).
