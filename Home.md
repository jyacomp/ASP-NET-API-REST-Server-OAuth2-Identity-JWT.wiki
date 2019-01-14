### Crear un app Bacía > Web API

### Se instala el paquete NuGet y se actualiza los paquetes
```console
  > System.IdentityModel.Tokens.Jwt
  > Microsoft.AspNetCore.Identity
  > EntityFramework
  > Microsoft.AspNet.Identity.EntityFramework
  > Microsoft.AspNet.Identity.Core
  > Microsoft.AspNet.Identity.OWIN
```
### En web.config se configurar el token.
```xml
<configuration>
  <appSettings>
    <add key="Issuer" value="http://localhost:50000"/>
    <add key="Audience" value="ServerOAuth"/>
    <add key="SecretKey" value="GVQXh0YNPZGYEL6I3anJF6idmahHU4up"/>
  </appSettings>
</configuration>
```	
### WebApiConfig.cs
## Se configurar el middleware de autenticación mediante token en Register

```csharp
using Microsoft.IdentityModel.Tokens;
using System;
using System.Collections.Generic;
using System.Configuration;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web;
using System.Web.Http;
 
namespace WebAppServerApiMVC5
{
    public static class WebApiConfig
    {
        public static void Register(HttpConfiguration config)
        {
            // Web API configuration and services
 
            // Web API routes
            config.MapHttpAttributeRoutes();
 
            config.MessageHandlers.Add(new TokenValidationHandler()); //Add
 
            config.Routes.MapHttpRoute(
                name: "DefaultApi",
                routeTemplate: "api/{controller}/{id}",
                defaults: new { id = RouteParameter.Optional }
            );
        }
    }

    //Add
    internal class TokenValidationHandler : DelegatingHandler
    {
        private static bool TryRetrieveToken(HttpRequestMessage request, out string token)
        {
            token = null;
            IEnumerable<string> authzHeaders;
            if (!request.Headers.TryGetValues("Authorization", out authzHeaders) || authzHeaders.Count() > 1)
            {
                return false;
            }
            var bearerToken = authzHeaders.ElementAt(0);
            token = bearerToken.StartsWith("Bearer ") ? bearerToken.Substring(7) : bearerToken;
            return true;
        }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpStatusCode statusCode;
            string token;
            if (!TryRetrieveToken(request, out token))
            {
                statusCode = HttpStatusCode.Unauthorized;
                return base.SendAsync(request, cancellationToken);
            }
            try
            {
                SecurityToken securityToken;
                var tokenHandler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
                TokenValidationParameters validationParameters = new TokenValidationParameters()
                {
                    ValidateActor = true,
                    // Ensure the token audience matches our audience value (default true):
                    ValidateAudience = true,
                    // Ensure the token hasn't expired:
                    RequireExpirationTime = true,
                    ValidateLifetime = true,
                    ValidateIssuerSigningKey = true,
                    ValidIssuer = ConfigurationManager.AppSettings["Issuer"],
                    ValidAudience = ConfigurationManager.AppSettings["Audience"],
                    // Specify the key used to sign the token:
                    IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(ConfigurationManager.AppSettings["SecretKey"])),
                    RequireSignedTokens = true,
                    // Clock skew compensates for server time drift. We recommend 5 minutes or less:
                    ClockSkew = TimeSpan.FromMinutes(5),
                    // Ensure the token was issued by a trusted authorization server (default true):
                    ValidateIssuer = true
                };
                Thread.CurrentPrincipal = tokenHandler.ValidateToken(token, validationParameters, out securityToken);
                HttpContext.Current.User = tokenHandler.ValidateToken(token, validationParameters, out securityToken);
                return base.SendAsync(request, cancellationToken);
            }
            catch (SecurityTokenValidationException)
            {
                statusCode = HttpStatusCode.Unauthorized;
            }
            catch (Exception)
            {
                statusCode = HttpStatusCode.InternalServerError;
            }
            return Task<HttpResponseMessage>.Factory.StartNew(() => new HttpResponseMessage(statusCode) { });
        }
        public bool LifetimeValidator(DateTime? notBefore, DateTime? expires, SecurityToken securityToken, TokenValidationParameters validationParameters)
        {
            if (expires != null)
            {
                if (DateTime.UtcNow < expires) return true;
            }
            return false;
        }
    }
    //Add end
}
```
###ApplicationDbContext.cs
##Se crea el contexto
```csharp
using System.Data.Entity;
using Microsoft.AspNet.Identity.EntityFramework;
 
namespace WebAppServerApiMVC5.Models
{
    public class InfoUser
    {
        public string User { get; set; }
        public string Password { get; set; }
    }
    public class ApplicationUser : IdentityUser { }
 
    public class ApplicationDbContext : IdentityDbContext<ApplicationUser>
    {
        public ApplicationDbContext() { }
        public DbSet<ApplicationUser> applicationUser { get; set; }
    }
}
```
### AuthController.cs
## Se crear un api para autenticación y generación del token
```csharp
using Microsoft.IdentityModel.Tokens;
using System;
using System.Configuration;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using System.Web.Http;

namespace WebApp.Controllers
{
    public class AuthController : ApiController
    {
        // GET: api/Auth
        [HttpGet]
        public IHttpActionResult Get()
        {
            // Definimos los privilegios
            var claims = new[]
            {
                new Claim(JwtRegisteredClaimNames.UniqueName, "name"),
                new Claim("Valor", "123546"),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
            };
            // Generamos el Token
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(ConfigurationManager.AppSettings["SecretKey"]));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            var token = new JwtSecurityToken
            (
                issuer: ConfigurationManager.AppSettings["Issuer"],
                audience: ConfigurationManager.AppSettings["Audience"],
                expires: DateTime.UtcNow.AddMinutes(600),
                claims: claims,
                notBefore: DateTime.UtcNow,
                signingCredentials: creds
            );
            // Retornamos el token
            // eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1bmlxdWVfbmFtZSI6Im5hbWUiLCJWYWxvciI6IjEyMzU0NiIsImp0aSI6IjY0N2Q5MGM0LTY3YzgtNGEyOS04MWZlLTZmOTI3MmRmNmRhMiIsIm5iZiI6MTU0NzQ5MTk3NCwiZXhwIjoxNTQ3NTI3OTc0LCJpc3MiOiJodHRwOi8vbG9jYWxob3N0OjU3NDUzIiwiYXVkIjoiU2VydmVyT0F1dGgifQ.zVyoOxU2unlMvQ8JINnplBYIzqzvxymdkfoiWILZbVE
            return Ok(new { response = new JwtSecurityTokenHandler().WriteToken(token) });
        }
    }
}
```
###ValuesController.cs
##Se crear un api para aplicar la autenticación
```csharp
using System.Collections.Generic;
using System.Web.Http;
 
namespace WebAppServerApiMVC5.Controllers
{
    public class Persona
    {
        public string id { get; set; }
        public string nombre { get; set; }
    }
    [Authorize]
    public class ValuesController : ApiController
    {
        // GET api/values
        [HttpGet]
        public IList<Persona> Get()
        {
            var personas = new List<Persona> {
                new Persona { id = "1", nombre = "nombre" },
                new Persona { id = "1", nombre = "nombre" }
            };
            return personas;
        }
 
        // GET api/values/5
        [HttpGet]
        public Persona Get(int id)
        {
            var result = new Persona { id = id.ToString(), nombre = "nombre" };
            return result;
        }
 
        // POST api/values
        [HttpPost]
        public IHttpActionResult Post([FromBody] Persona value)
        {
            return RedirectToRoute("GetID", new { id = value.id });
        }
 
        // PUT api/values/5
        [HttpPut]
        public IHttpActionResult Put(int id, [FromBody] Persona value)
        {
            return RedirectToRoute("GetID", new { id = id });
        }
 
        // DELETE api/values/5
        [HttpDelete]
        public IHttpActionResult Delete(int id)
        {
            return Ok(id);
        } 
    }
}
```