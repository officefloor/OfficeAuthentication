# Adding sign in

Signing in is made of two parts:

* **The base,** OfficeCloud's [`cognito`](https://cloud.officefloor.net/cognito/): the user pool, the session and its cookie, signing out, and roles. It knows no way of signing in by itself.
* **A plug in for each way of signing in,** from OfficeAuthentication. Being on the application's class path is all it needs.

So the rest of the application is the same whichever ways its people use, and a way can be added or taken away later.

## Choosing the ways

| Way | Choose it when | Cost |
| --- | --- | --- |
| [Password](/password/) | People may have no account elsewhere, or the business invites them | In Cognito's free 10,000 monthly active users |
| [Google](/google/) | Most people have a Google account | In the free 10,000 |
| [Facebook](/facebook/) | Customers find the business through Facebook | In the free 10,000 |
| [Apple](/apple/) | Customers mostly use Apple devices | In the free 10,000, and needs a paid Apple Developer account |
| [Amazon](/amazon/) | Customers already buy through Amazon | In the free 10,000 |
| [LinkedIn](/linkedin/) | People sign in for their work | Only 50 free a month, then charged for each person |

Today each way makes an account of its own, so one person signing in by two ways is two users.

## Adding one

Start from an application [made with OfficeBuild](https://build.officefloor.net/make-an-application/), then add the plug in, such as the password:

```bash
mvn -pl app officebuild:add -Dofficebuild.name=cognito
mvn -pl app officebuild:add -Dofficebuild.name=password
mvn -pl app officebuild:install -Dofficebuild.name=password
```

`install` keeps the settings the plug in needs, and answers with what is still missing. Then add sign in to `Application.java`, as [`cognito`'s page](https://cloud.officefloor.net/cognito/) shows, and follow the plug in's own page. An AI does the same with the MCP server's `add_component` and `provide`.

## Trying it on your computer

Nothing is needed from a provider to try it. Run the application, and signing in with Google, Facebook or another provider shows a page listing your seed users to sign in as. A password is checked by Cognito in AWS Emulator.

## Going live

Each provider gives its own identifier and secret, made in its console, as each plug in's page says. You give them [as you deploy](https://build.officefloor.net/deploy-to-aws/), and they are kept in your AWS account, never in a file.

## Writing your own

A plug in made by others has a repository of its own, built on `officeauthentication_provider`, the base for providers, and proven with `officeauthentication_test`, the same checks every plug in here passes.
